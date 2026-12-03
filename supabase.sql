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

-- קודים התחלתיים רק אם עדיין אין קודים. יש להחליף אותם מיד מתוך האתר (הגדרות קודי גישה)
insert into public.tet1_codes (role, code_hash)
select r, extensions.crypt(c, extensions.gen_salt('bf'))
from (values ('teacher', 'SAMI100'), ('counselor', 'FIFA200')) v(r, c)
where not exists (select 1 from public.tet1_codes)
on conflict do nothing;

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

-- כניסה: מחזיר 'teacher' / 'counselor' או null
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
  if public.tet1_role_for(p_code) is null then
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

-- שינוי קודים: רק עם קוד המחנך הנוכחי
create or replace function public.tet1_set_codes(p_code text, p_teacher text, p_counselor text)
returns void language plpgsql security definer set search_path = public, extensions as $$
declare t text := public.tet1_normalize_code(p_teacher);
        c text := public.tet1_normalize_code(p_counselor);
begin
  if public.tet1_role_for(p_code) is distinct from 'teacher' then
    raise exception 'only the teacher can change codes' using errcode = '42501';
  end if;
  if length(t) < 3 or length(c) < 3 or t = c then
    raise exception 'invalid codes';
  end if;
  insert into public.tet1_codes (role, code_hash) values
    ('teacher', extensions.crypt(t, extensions.gen_salt('bf'))),
    ('counselor', extensions.crypt(c, extensions.gen_salt('bf')))
  on conflict (role) do update set code_hash = excluded.code_hash;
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
revoke all on function public.tet1_set_codes(text, text, text) from public;
grant execute on function public.tet1_login(text) to anon, authenticated;
grant execute on function public.tet1_merge_doc(text, text, text, jsonb) to anon, authenticated;
grant execute on function public.tet1_set_codes(text, text, text) to anon, authenticated;

-- ===== עדכונים בזמן אמת =====
do $$ begin
  alter publication supabase_realtime add table public.tet1_docs;
exception when duplicate_object then null;
end $$;
