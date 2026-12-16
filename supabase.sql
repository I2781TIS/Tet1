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
  if p_col = 'class_meta' and p_id <> 'partners' then
    raise exception 'invalid document %', p_id;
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

-- ===== עדכונים בזמן אמת =====
do $$ begin
  alter publication supabase_realtime add table public.tet1_docs;
exception when duplicate_object then null;
end $$;
