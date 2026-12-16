-- Tet1 בלבד: כל הטבלאות והפונקציות מתחילות ב-tet1_ ולא נוגעות בפרויקטים אחרים
-- הרצה: Supabase → SQL Editor → New query → הדבק את כל הקובץ → Run
-- בטוח להריץ שוב: הקובץ מעדכן את מה שכבר קיים ולא מוחק נתונים

create extension if not exists pgcrypto with schema extensions;

-- ===== נתוני הכיתה (קריאה לכולם, כתיבה רק עם קוד מחנך/מדריך) =====
create table if not exists public.tet1_docs (
  col        text not null,
  id         text not null,
  data       jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now(),
  primary key (col, id)
);

-- ===== קודי גישה: שמורים מוצפנים (hash) בטבלה שאף אחד מבחוץ לא יכול לקרוא =====
create table if not exists public.tet1_codes (
  role      text primary key check (role in ('teacher', 'counselor')),
  code_hash text not null
);
alter table public.tet1_codes enable row level security;
revoke all on public.tet1_codes from anon, authenticated;

-- ===== מחנכים: כניסה עם Google או קישור במייל. רק מיילים ברשימה הזו מקבלים הרשאת מחנך =====
-- הוספת מחנך (מריצים בנפרד, עם המייל האמיתי):  insert into public.tet1_teachers (email) values ('name@gmail.com');
create table if not exists public.tet1_teachers (
  email text primary key check (email = lower(email))
);
alter table public.tet1_teachers enable row level security;
revoke all on public.tet1_teachers from anon, authenticated;

-- קודים התחלתיים רק אם עדיין אין קודים. יש להחליף אותם מיד מתוך האתר (הגדרות קודי גישה)
insert into public.tet1_codes (role, code_hash)
select r, extensions.crypt(c, extensions.gen_salt('bf'))
from (values ('teacher', 'SAMI100'), ('counselor', 'FIFA200')) v(r, c)
where not exists (select 1 from public.tet1_codes)
on conflict do nothing;

-- למחנך אין יותר קוד – הכניסה שלו רק עם מייל
delete from public.tet1_codes where role = 'teacher';

-- הקודים הישנים נשמרו בעבר כטקסט גלוי בטבלת הנתונים – מוחקים
delete from public.tet1_docs where col = 'class_meta' and id = 'access_codes';

create or replace function public.tet1_normalize_code(p_code text)
returns text language sql immutable as $$
  select upper(regexp_replace(coalesce(p_code, ''), '\s', '', 'g'))
$$;

create or replace function public.tet1_role_for(p_code text)
returns text language sql stable security definer set search_path = public, extensions as $$
  select role from public.tet1_codes
  where code_hash = extensions.crypt(public.tet1_normalize_code(p_code), code_hash)
  order by role = 'teacher' desc
  limit 1
$$;

-- האם המשתמש המחובר (Google / קישור במייל) הוא מחנך מורשה
create or replace function public.tet1_is_teacher()
returns boolean language sql stable security definer set search_path = public as $$
  select exists (
    select 1 from public.tet1_teachers
    where email = lower(coalesce(auth.jwt() ->> 'email', ''))
  )
$$;

-- מחזיר 'teacher' אם המשתמש המחובר מורשה, אחרת null
create or replace function public.tet1_whoami()
returns text language sql stable security definer set search_path = public as $$
  select case when public.tet1_is_teacher() then 'teacher' end
$$;

-- כניסה עם קוד (מדריך בלבד): מחזיר 'counselor' או null
create or replace function public.tet1_login(p_code text)
returns text language plpgsql security definer set search_path = public as $$
begin
  perform pg_sleep(0.3); -- מאט ניחושים
  return public.tet1_role_for(p_code);
end;
$$;

-- מיזוג עמוק של JSON (כמו setDoc עם merge ב-Firebase)
create or replace function public.tet1_jsonb_deep_merge(a jsonb, b jsonb)
returns jsonb language sql immutable as $$
  select case
    when jsonb_typeof(a) = 'object' and jsonb_typeof(b) = 'object' then (
      select coalesce(jsonb_object_agg(k,
        case when a ? k and b ? k then public.tet1_jsonb_deep_merge(a -> k, b -> k)
             when b ? k then b -> k
             else a -> k end), '{}'::jsonb)
      from (select jsonb_object_keys(a) as k union select jsonb_object_keys(b)) keys
    )
    else b
  end
$$;

-- גרסה ישנה בלי קוד – מבוטלת
drop function if exists public.tet1_merge_doc(text, text, jsonb);

create or replace function public.tet1_merge_doc(p_code text, p_col text, p_id text, p_patch jsonb)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.tet1_is_teacher() and public.tet1_role_for(p_code) is distinct from 'counselor' then
    raise exception 'invalid access code' using errcode = '42501';
  end if;
  if p_col not in ('daily_records', 'weekly_dorm', 'weekly_friends', 'chavruta_records', 'class_meta') then
    raise exception 'invalid collection %', p_col;
  end if;
  if p_col = 'class_meta' and p_id not in ('partners', 'roster') then
    raise exception 'invalid document %', p_id;
  end if;
  if p_col = 'class_meta' and p_id = 'roster' and not public.tet1_is_teacher() then
    raise exception 'only the teacher can manage students' using errcode = '42501';
  end if;
  insert into public.tet1_docs (col, id, data) values (p_col, p_id, p_patch)
  on conflict (col, id) do update
    set data = public.tet1_jsonb_deep_merge(public.tet1_docs.data, excluded.data), updated_at = now();
end;
$$;

-- גרסה ישנה (שינוי קוד מחנך) – מבוטלת
drop function if exists public.tet1_set_codes(text, text, text);

-- שינוי קוד המדריך: רק מחנך מחובר
create or replace function public.tet1_set_counselor_code(p_counselor text)
returns void language plpgsql security definer set search_path = public, extensions as $$
declare c text := public.tet1_normalize_code(p_counselor);
begin
  if not public.tet1_is_teacher() then
    raise exception 'only the teacher can change codes' using errcode = '42501';
  end if;
  if length(c) < 3 then
    raise exception 'invalid code';
  end if;
  insert into public.tet1_codes (role, code_hash) values ('counselor', extensions.crypt(c, extensions.gen_salt('bf')))
  on conflict (role) do update set code_hash = excluded.code_hash;
end;
$$;

-- ===== קודי תלמידים: לכל תלמיד קוד אישי (שמור מוצפן) =====
create table if not exists public.tet1_student_codes (
  student_id text primary key,
  code_hash  text not null
);
alter table public.tet1_student_codes enable row level security;
revoke all on public.tet1_student_codes from anon, authenticated;

-- כניסת תלמיד: מחזיר את מזהה התלמיד או null
create or replace function public.tet1_student_login(p_code text)
returns text language plpgsql security definer set search_path = public, extensions as $$
declare c text := public.tet1_normalize_code(p_code);
        sid text;
begin
  perform pg_sleep(0.3); -- מאט ניחושים
  if length(c) < 4 then return null; end if;
  select student_id into sid from public.tet1_student_codes
  where code_hash = extensions.crypt(c, code_hash) limit 1;
  return sid;
end;
$$;

-- איפוס קוד לתלמיד (מחנך מחובר בלבד): מחזיר את הקוד החדש
create or replace function public.tet1_reset_student_code(p_student_id text)
returns text language plpgsql security definer set search_path = public, extensions as $$
declare c text;
begin
  if not public.tet1_is_teacher() then
    raise exception 'only the teacher can reset codes' using errcode = '42501';
  end if;
  if p_student_id !~ '^st_[0-9]{2}$' then
    raise exception 'invalid student';
  end if;
  loop
    c := lpad((floor(random() * 900000) + 100000)::int::text, 6, '0');
    exit when not exists (select 1 from public.tet1_student_codes where code_hash = extensions.crypt(c, code_hash));
  end loop;
  insert into public.tet1_student_codes (student_id, code_hash) values (p_student_id, extensions.crypt(c, extensions.gen_salt('bf')))
  on conflict (student_id) do update set code_hash = excluded.code_hash;
  return c;
end;
$$;

-- ===== הרשאות =====
alter table public.tet1_docs enable row level security;
grant select on public.tet1_docs to anon, authenticated;
drop policy if exists "tet1 read docs" on public.tet1_docs;
create policy "tet1 read docs" on public.tet1_docs for select to anon, authenticated using (true);

revoke all on function public.tet1_role_for(text) from public, anon, authenticated;
revoke all on function public.tet1_login(text) from public;
revoke all on function public.tet1_merge_doc(text, text, text, jsonb) from public;
revoke all on function public.tet1_set_counselor_code(text) from public;
revoke all on function public.tet1_is_teacher() from public, anon, authenticated;
revoke all on function public.tet1_whoami() from public;
grant execute on function public.tet1_whoami() to anon, authenticated;
grant execute on function public.tet1_login(text) to anon, authenticated;
grant execute on function public.tet1_merge_doc(text, text, text, jsonb) to anon, authenticated;
grant execute on function public.tet1_set_counselor_code(text) to anon, authenticated;
revoke all on function public.tet1_student_login(text) from public;
revoke all on function public.tet1_reset_student_code(text) from public;
grant execute on function public.tet1_student_login(text) to anon, authenticated;
grant execute on function public.tet1_reset_student_code(text) to anon, authenticated;

-- מחיקת קוד של תלמיד שהוסר (מחנך בלבד)
create or replace function public.tet1_delete_student_code(p_student_id text)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.tet1_is_teacher() then
    raise exception 'only the teacher can delete codes' using errcode = '42501';
  end if;
  delete from public.tet1_student_codes where student_id = p_student_id;
end;
$$;
revoke all on function public.tet1_delete_student_code(text) from public;
grant execute on function public.tet1_delete_student_code(text) to anon, authenticated;

-- ===== תיק תלמיד אישי (מידע רגיש: נגיש רק למחנך ולמדריך, לא לתלמידים ולא לציבור) =====
create table if not exists public.tet1_file_entries (
  id         uuid primary key default gen_random_uuid(),
  student_id text not null,
  section    text not null check (section in ('info', 'status', 'goals', 'talk_student', 'talk_parents', 'events')),
  entry_date date not null default current_date,
  body       jsonb not null default '{}'::jsonb,
  author     text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists tet1_file_entries_student on public.tet1_file_entries (student_id);
alter table public.tet1_file_entries enable row level security;
revoke all on table public.tet1_file_entries from public, anon, authenticated;

-- מי מחובר: 'מחנך' / 'מדריך' / null
create or replace function public.tet1_file_author(p_code text)
returns text language plpgsql stable security definer set search_path = public as $$
begin
  if public.tet1_is_teacher() then return 'מחנך'; end if;
  if public.tet1_role_for(p_code) = 'counselor' then return 'מדריך'; end if;
  return null;
end;
$$;
revoke all on function public.tet1_file_author(text) from public, anon, authenticated;

create or replace function public.tet1_file_list(p_code text)
returns setof public.tet1_file_entries language plpgsql stable security definer set search_path = public as $$
begin
  if public.tet1_file_author(p_code) is null then
    raise exception 'no access' using errcode = '42501';
  end if;
  return query select * from public.tet1_file_entries order by entry_date desc, created_at desc;
end;
$$;

create or replace function public.tet1_file_save(p_code text, p_id uuid, p_student_id text, p_section text, p_date date, p_body jsonb)
returns public.tet1_file_entries language plpgsql security definer set search_path = public as $$
declare
  who text := public.tet1_file_author(p_code);
  r public.tet1_file_entries;
begin
  if who is null then
    raise exception 'no access' using errcode = '42501';
  end if;
  if p_section = 'info' and p_id is null then
    select id into p_id from public.tet1_file_entries where student_id = p_student_id and section = 'info' limit 1;
  end if;
  if p_id is null then
    insert into public.tet1_file_entries (student_id, section, entry_date, body, author)
    values (p_student_id, p_section, coalesce(p_date, current_date), coalesce(p_body, '{}'::jsonb), who)
    returning * into r;
  else
    update public.tet1_file_entries
       set entry_date = coalesce(p_date, entry_date), body = coalesce(p_body, body), author = who, updated_at = now()
     where id = p_id
    returning * into r;
    if r.id is null then raise exception 'entry not found'; end if;
  end if;
  return r;
end;
$$;

create or replace function public.tet1_file_delete(p_code text, p_id uuid)
returns void language plpgsql security definer set search_path = public as $$
begin
  if public.tet1_file_author(p_code) is null then
    raise exception 'no access' using errcode = '42501';
  end if;
  delete from public.tet1_file_entries where id = p_id;
end;
$$;

revoke all on function public.tet1_file_list(text) from public;
revoke all on function public.tet1_file_save(text, uuid, text, text, date, jsonb) from public;
revoke all on function public.tet1_file_delete(text, uuid) from public;
grant execute on function public.tet1_file_list(text) to anon, authenticated;
grant execute on function public.tet1_file_save(text, uuid, text, text, date, jsonb) to anon, authenticated;
grant execute on function public.tet1_file_delete(text, uuid) to anon, authenticated;

-- ===== תלמידים אחראים: מסמנים תפילות והתנהגות בשיעור לכל הכיתה, וכל שינוי נרשם =====
create table if not exists public.tet1_student_editors (student_id text primary key);
alter table public.tet1_student_editors enable row level security;
revoke all on table public.tet1_student_editors from public, anon, authenticated;
insert into public.tet1_student_editors (student_id) values ('st_19'), ('st_30') on conflict do nothing;

create table if not exists public.tet1_change_log (
  id        bigserial primary key,
  at        timestamptz not null default now(),
  actor     text not null,
  day       date not null,
  target    text not null,
  field     text not null,
  old_value text,
  new_value text
);
create index if not exists tet1_change_log_at on public.tet1_change_log (at desc);
alter table public.tet1_change_log enable row level security;
revoke all on table public.tet1_change_log from public, anon, authenticated;

-- תלמיד אחראי לפי הקוד שלו (או null)
create or replace function public.tet1_editor_for(p_code text)
returns text language plpgsql stable security definer set search_path = public, extensions as $$
declare c text := public.tet1_normalize_code(p_code);
        sid text;
begin
  if length(c) < 4 then return null; end if;
  select sc.student_id into sid from public.tet1_student_codes sc
  join public.tet1_student_editors e on e.student_id = sc.student_id
  where sc.code_hash = extensions.crypt(c, sc.code_hash) limit 1;
  return sid;
end;
$$;
revoke all on function public.tet1_editor_for(text) from public, anon, authenticated;

create or replace function public.tet1_student_is_editor(p_code text)
returns boolean language sql stable security definer set search_path = public as $$
  select public.tet1_editor_for(p_code) is not null;
$$;

create or replace function public.tet1_student_set(p_code text, p_date date, p_student_id text, p_field text, p_value text)
returns void language plpgsql security definer set search_path = public as $$
declare
  actor text := public.tet1_editor_for(p_code);
  old text;
  v text := coalesce(p_value, '');
begin
  if actor is null then
    raise exception 'no access' using errcode = '42501';
  end if;
  if p_field not in ('shacharit', 'mincha', 'lessons') then
    raise exception 'field not allowed';
  end if;
  if (p_field = 'lessons' and v not in ('', '1', '2', '3', 'disturbance'))
     or (p_field <> 'lessons' and v not in ('', 'yes', 'no')) then
    raise exception 'invalid value';
  end if;
  if extract(isodow from p_date) in (5, 6) or p_date > current_date + 1 or p_date < current_date - 60 then
    raise exception 'invalid date';
  end if;
  select data->'students'->p_student_id->>p_field into old
  from public.tet1_docs where col = 'daily_records' and id = p_date::text;
  insert into public.tet1_docs (col, id, data)
  values ('daily_records', p_date::text, jsonb_build_object('date', p_date::text, 'students',
          jsonb_build_object(p_student_id, jsonb_build_object(p_field, v, '_by', jsonb_build_object(p_field, actor)))))
  on conflict (col, id) do update
    set data = public.tet1_jsonb_deep_merge(public.tet1_docs.data, excluded.data), updated_at = now();
  insert into public.tet1_change_log (actor, day, target, field, old_value, new_value)
  values (actor, p_date, p_student_id, p_field, old, v);
end;
$$;

create or replace function public.tet1_change_log_list(p_code text)
returns setof public.tet1_change_log language plpgsql stable security definer set search_path = public as $$
begin
  if not public.tet1_is_teacher() and public.tet1_role_for(p_code) is distinct from 'counselor' then
    raise exception 'no access' using errcode = '42501';
  end if;
  return query select * from public.tet1_change_log order by at desc limit 300;
end;
$$;

create or replace function public.tet1_list_student_editors()
returns setof text language plpgsql stable security definer set search_path = public as $$
begin
  if not public.tet1_is_teacher() then
    raise exception 'no access' using errcode = '42501';
  end if;
  return query select student_id from public.tet1_student_editors;
end;
$$;

create or replace function public.tet1_set_student_editor(p_student_id text, p_on boolean)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.tet1_is_teacher() then
    raise exception 'no access' using errcode = '42501';
  end if;
  if p_on then
    insert into public.tet1_student_editors (student_id) values (p_student_id) on conflict do nothing;
  else
    delete from public.tet1_student_editors where student_id = p_student_id;
  end if;
end;
$$;

revoke all on function public.tet1_student_is_editor(text) from public;
revoke all on function public.tet1_student_set(text, date, text, text, text) from public;
revoke all on function public.tet1_change_log_list(text) from public;
revoke all on function public.tet1_list_student_editors() from public;
revoke all on function public.tet1_set_student_editor(text, boolean) from public;
grant execute on function public.tet1_student_is_editor(text) to anon, authenticated;
grant execute on function public.tet1_student_set(text, date, text, text, text) to anon, authenticated;
grant execute on function public.tet1_change_log_list(text) to anon, authenticated;
grant execute on function public.tet1_list_student_editors() to anon, authenticated;
grant execute on function public.tet1_set_student_editor(text, boolean) to anon, authenticated;

-- ===== עדכונים בזמן אמת =====
do $$ begin
  alter publication supabase_realtime add table public.tet1_docs;
exception when duplicate_object then null;
end $$;
