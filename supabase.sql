-- Tet1 בלבד: כל הטבלאות והפונקציות מתחילות ב-tet1_ ולא נוגעות בפרויקטים אחרים
-- הרצה: Supabase → SQL Editor → New query → הדבק את כל הקובץ → Run
-- בטוח להריץ שוב: הקובץ מעדכן את מה שכבר קיים ולא מוחק נתונים

create extension if not exists pgcrypto with schema extensions;

-- ===== נתוני הכיתה (קריאה וכתיבה רק למשתמשים מחוברים, לפי תפקיד) =====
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
-- תפקיד לתצוגה וליומן: 'מחנך' או 'מנהל' (אותן הרשאות). הוספת מנהל:
-- insert into public.tet1_teachers (email, title) values ('name@example.com', 'מנהל');
alter table public.tet1_teachers add column if not exists title text not null default 'מחנך' check (title in ('מחנך', 'מנהל'));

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
  ) and (
    coalesce(auth.jwt() ->> 'session_id', '') = ''
    or exists (select 1 from auth.sessions s
               where s.id::text = auth.jwt() ->> 'session_id' and s.created_at > now() - interval '8 hours')
  )
$$;

-- 'מחנך' / 'מנהל' של המשתמש המחובר (לרישום ביומן)
create or replace function public.tet1_staff_title()
returns text language sql stable security definer set search_path = public as $$
  select coalesce((select title from public.tet1_teachers where email = lower(coalesce(auth.jwt() ->> 'email', ''))), 'מחנך')
$$;
revoke all on function public.tet1_staff_title() from public, anon;
grant execute on function public.tet1_staff_title() to authenticated;

-- מחזיר 'teacher' אם המשתמש המחובר מורשה, אחרת null
create or replace function public.tet1_whoami()
returns text language sql stable security definer set search_path = public as $$
  select case when public.tet1_is_teacher() then 'teacher' end
$$;

-- ===== הגנה מניחוש קודים: הגבלת ניסיונות שגויים לפי כתובת IP =====
create table if not exists public.tet1_auth_fails (
  id bigserial primary key,
  ip text not null,
  at timestamptz not null default now()
);
create index if not exists tet1_auth_fails_at on public.tet1_auth_fails (at);
alter table public.tet1_auth_fails enable row level security;
revoke all on table public.tet1_auth_fails from public, anon, authenticated;
-- סוג הניסיון: student / counselor / other. החסימה הכללית נפרדת לכל סוג,
-- כך שמי שמנחש קודי תלמידים לא נועל בחוץ את המדריכים
alter table public.tet1_auth_fails add column if not exists kind text not null default 'other';
create index if not exists tet1_auth_fails_kind_at on public.tet1_auth_fails (kind, at);

create or replace function public.tet1_client_ip()
returns text language plpgsql stable as $$
declare h json;
begin
  begin
    h := nullif(current_setting('request.headers', true), '')::json;
  exception when others then h := null;
  end;
  return coalesce(nullif(h->>'cf-connecting-ip', ''), nullif(trim(split_part(coalesce(h->>'x-forwarded-for', ''), ',', 1)), ''), 'unknown');
end;
$$;

-- עוצר אחרי 30 ניסיונות שגויים מאותה כתובת ב-15 דקות.
-- בנוסף, תקרה כללית לכל סוג בנפרד: תלמידים 500, מדריכים 300, אחר 1000.
-- הכניסה של הצוות במייל ובטביעת אצבע לא עוברת כאן ולא נחסמת.
drop function if exists public.tet1_guard();
drop function if exists public.tet1_note_fail();
create or replace function public.tet1_guard(p_kind text default 'other')
returns void language plpgsql security definer set search_path = public as $$
declare v_ip text := public.tet1_client_ip();
        k text := case when p_kind in ('student', 'counselor') then p_kind else 'other' end;
        cap int := case k when 'student' then 500 when 'counselor' then 300 else 1000 end;
begin
  if (select count(*) from public.tet1_auth_fails f where f.ip = v_ip and f.at > now() - interval '15 minutes') >= 30
     or (select count(*) from public.tet1_auth_fails f where f.kind = k and f.at > now() - interval '15 minutes') >= cap then
    raise exception 'too many attempts, try again later' using errcode = '42501';
  end if;
end;
$$;

create or replace function public.tet1_note_fail(p_kind text default 'other')
returns void language plpgsql security definer set search_path = public as $$
begin
  insert into public.tet1_auth_fails (ip, kind)
  values (public.tet1_client_ip(), case when p_kind in ('student', 'counselor') then p_kind else 'other' end);
  delete from public.tet1_auth_fails where at < now() - interval '1 day';
end;
$$;
revoke all on function public.tet1_client_ip() from public, anon, authenticated;
revoke all on function public.tet1_guard(text) from public, anon, authenticated;
revoke all on function public.tet1_note_fail(text) from public, anon, authenticated;


-- מיזוג עמוק של JSON (כמו setDoc עם merge ב-Firebase)

-- ===== תקן משרד החינוך: יומן פעולות (לא ניתן לשינוי או מחיקה) =====
create table if not exists public.tet1_audit (
  id     bigserial primary key,
  at     timestamptz not null default now(),
  actor  text not null,
  action text not null,
  detail text,
  ip     text,
  ua     text
);
create index if not exists tet1_audit_at on public.tet1_audit (at desc);
alter table public.tet1_audit enable row level security;
revoke all on table public.tet1_audit from public, anon, authenticated;

-- יומנים מוגנים: אי אפשר לערוך או למחוק רשומה, חוץ מניקוי אוטומטי של רשומות ישנות
create or replace function public.tet1_log_protect()
returns trigger language plpgsql as $$
begin
  if coalesce(current_setting('tet1.purge', true), '') <> 'on' then
    raise exception 'audit log is append-only' using errcode = '42501';
  end if;
  return old;
end;
$$;
drop trigger if exists tet1_audit_protect on public.tet1_audit;
create trigger tet1_audit_protect before update or delete on public.tet1_audit
  for each row execute function public.tet1_log_protect();
drop trigger if exists tet1_audit_no_truncate on public.tet1_audit;
create trigger tet1_audit_no_truncate before truncate on public.tet1_audit
  for each statement execute function public.tet1_log_protect();

create or replace function public.tet1_audit_add(p_actor text, p_action text, p_detail text default null)
returns void language plpgsql security definer set search_path = public as $$
declare h json;
begin
  begin h := nullif(current_setting('request.headers', true), '')::json; exception when others then h := null; end;
  insert into public.tet1_audit (actor, action, detail, ip, ua)
  values (left(coalesce(p_actor, '?'), 60), left(p_action, 80), left(p_detail, 300), public.tet1_client_ip(), left(coalesce(h->>'user-agent', ''), 300));
end;
$$;
revoke all on function public.tet1_audit_add(text, text, text) from public, anon, authenticated;
revoke all on function public.tet1_log_protect() from public, anon, authenticated;

-- ===== כניסה ביומטרית (Passkeys): טביעת אצבע / Face ID במקום קוד בכל פעם =====
-- המפתח הפרטי נשאר בשבב המאובטח של הטלפון ולא יוצא ממנו. בשרת נשמר רק המפתח הציבורי.
create table if not exists public.tet1_passkeys (
  id          text primary key,
  public_key  text not null,
  counter     bigint not null default 0,
  transports  text[],
  role        text not null check (role in ('teacher', 'counselor', 'student')),
  student_id  text,
  email       text,
  device      text,
  created_at  timestamptz not null default now(),
  last_used   timestamptz
);
alter table public.tet1_passkeys enable row level security;
revoke all on table public.tet1_passkeys from public, anon, authenticated;
create table if not exists public.tet1_webauthn_challenges (
  challenge  text primary key,
  kind       text not null check (kind in ('register', 'auth')),
  role       text,
  student_id text,
  email      text,
  created_at timestamptz not null default now()
);
alter table public.tet1_webauthn_challenges enable row level security;
revoke all on table public.tet1_webauthn_challenges from public, anon, authenticated;
alter table public.tet1_passkeys add column if not exists counselor text;
alter table public.tet1_webauthn_challenges add column if not exists counselor text;
do $$ begin
  if exists (select 1 from pg_roles where rolname = 'service_role') then
    grant select, insert, update, delete on public.tet1_passkeys, public.tet1_webauthn_challenges to service_role;
    grant select on public.tet1_teachers to service_role;
  end if;
end $$;

-- ===== תקן משרד החינוך: חיבורים (Session) עם תוקף =====
-- בכניסה עם קוד, השרת מנפיק אסימון אקראי. במכשיר נשמר רק האסימון (לא הקוד), והוא פג אחרי
-- 30 דקות בלי פעילות או 8 שעות מהכניסה (סעיפים 4.1.6, 4.1.7 בתקן)
create table if not exists public.tet1_sessions (
  token_hash text primary key,
  role       text not null check (role in ('counselor', 'student')),
  student_id text,
  created_at timestamptz not null default now(),
  last_seen  timestamptz not null default now(),
  ip         text,
  ua         text
);
alter table public.tet1_sessions enable row level security;
revoke all on table public.tet1_sessions from public, anon, authenticated;
alter table public.tet1_sessions add column if not exists counselor text;

-- ===== מדריכים: לכל מדריך שם וקוד משלו (הקוד שמור מוצפן) =====
create table if not exists public.tet1_counselor_codes (
  name      text primary key check (length(name) between 1 and 30),
  code_hash text not null
);
alter table public.tet1_counselor_codes enable row level security;
revoke all on public.tet1_counselor_codes from public, anon, authenticated;
-- הקוד המשותף הישן עובר למדריך הראשון (שי), ואז נמחק מהטבלה הישנה
insert into public.tet1_counselor_codes (name, code_hash)
select 'שי', code_hash from public.tet1_codes where role = 'counselor'
on conflict (name) do nothing;
delete from public.tet1_codes where role = 'counselor';

-- איזה מדריך שייך לקוד הזה (או null)
create or replace function public.tet1_counselor_for(p_code text)
returns text language sql stable security definer set search_path = public, extensions as $$
  select name from public.tet1_counselor_codes
  where code_hash = extensions.crypt(public.tet1_normalize_code(p_code), code_hash)
  limit 1
$$;
revoke all on function public.tet1_counselor_for(text) from public, anon, authenticated;

create or replace function public.tet1_hash_token(p_token text)
returns text language sql immutable as $$
  select encode(extensions.digest(coalesce(p_token, ''), 'sha256'), 'hex')
$$;

create or replace function public.tet1_session_row(p_token text)
returns public.tet1_sessions language sql stable security definer set search_path = public as $$
  select * from public.tet1_sessions
  where p_token like 'S.%' and token_hash = public.tet1_hash_token(p_token)
    and created_at > now() - interval '8 hours' and last_seen > now() - interval '30 minutes'
$$;
revoke all on function public.tet1_hash_token(text) from public, anon, authenticated;
revoke all on function public.tet1_session_row(text) from public, anon, authenticated;

create or replace function public.tet1_session_role(p_token text)
returns text language sql stable security definer set search_path = public as $$
  select (public.tet1_session_row(p_token)).role
$$;
revoke all on function public.tet1_session_role(text) from public, anon, authenticated;

-- מי מבצע את הפעולה (לרישום ביומן)
create or replace function public.tet1_actor(p_token text)
returns text language plpgsql stable security definer set search_path = public as $$
declare r public.tet1_sessions;
begin
  if public.tet1_is_teacher() then return public.tet1_staff_title(); end if;
  r := public.tet1_session_row(p_token);
  if r.role = 'counselor' then return 'מדריך ' || coalesce(r.counselor, ''); end if;
  if r.role = 'student' then return 'תלמיד ' || r.student_id; end if;
  return 'לא מזוהה';
end;
$$;
revoke all on function public.tet1_actor(text) from public, anon, authenticated;

-- פעילות של המשתמש מאריכה את החיבור (עד 8 שעות מהכניסה)
create or replace function public.tet1_session_touch(p_token text)
returns void language sql security definer set search_path = public as $$
  update public.tet1_sessions set last_seen = now()
  where token_hash = public.tet1_hash_token(p_token) and last_seen < now() - interval '30 seconds'
    and created_at > now() - interval '8 hours' and last_seen > now() - interval '30 minutes'
$$;
revoke all on function public.tet1_session_touch(text) from public, anon, authenticated;

-- כניסה עם קוד: p_kind = 'counselor' או 'student'. מחזיר {role, token, student_id, editor} או null
create or replace function public.tet1_session_start(p_kind text, p_code text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare c text := public.tet1_normalize_code(p_code);
        sid text; tok text; h json; cname text;
begin
  perform public.tet1_guard(p_kind);
  perform pg_sleep(0.3); -- מאט ניחושים
  if p_kind = 'counselor' then
    cname := public.tet1_counselor_for(c);
    sid := case when cname is null then null else '' end;
  elsif p_kind = 'student' and length(c) >= 4 then
    select student_id into sid from public.tet1_student_codes where code_hash = extensions.crypt(c, code_hash) limit 1;
  end if;
  if sid is null then
    perform public.tet1_note_fail(p_kind);
    perform public.tet1_audit_add('לא מזוהה', 'login failed', coalesce(p_kind, ''));
    return null;
  end if;
  tok := 'S.' || translate(encode(extensions.gen_random_bytes(32), 'base64'), '+/=', '-_');
  begin h := nullif(current_setting('request.headers', true), '')::json; exception when others then h := null; end;
  insert into public.tet1_sessions (token_hash, role, student_id, counselor, ip, ua)
  values (public.tet1_hash_token(tok), p_kind, nullif(sid, ''), cname, public.tet1_client_ip(), left(coalesce(h->>'user-agent', ''), 300));
  delete from public.tet1_sessions where created_at < now() - interval '8 hours' or last_seen < now() - interval '30 minutes';
  perform public.tet1_audit_add(case when p_kind = 'counselor' then 'מדריך ' || cname else 'תלמיד ' || sid end, 'login', null);
  perform set_config('tet1.purge', 'on', true);
  delete from public.tet1_audit where at < now() - interval '2 years';
  perform set_config('tet1.purge', 'off', true);
  return jsonb_build_object('role', p_kind, 'token', tok, 'student_id', nullif(sid, ''), 'counselor', cname,
    'editor', exists (select 1 from public.tet1_student_editors e where e.student_id = sid));
end;
$$;

-- שחזור חיבור ברענון: מחזיר את פרטי החיבור אם עדיין בתוקף
create or replace function public.tet1_session_info(p_token text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare r public.tet1_sessions;
begin
  r := public.tet1_session_row(p_token);
  if r.token_hash is null then return null; end if;
  perform public.tet1_session_touch(p_token);
  return jsonb_build_object('role', r.role, 'student_id', r.student_id, 'counselor', r.counselor,
    'editor', exists (select 1 from public.tet1_student_editors e where e.student_id = r.student_id));
end;
$$;

create or replace function public.tet1_session_ping(p_token text)
returns boolean language plpgsql security definer set search_path = public as $$
begin
  if (public.tet1_session_row(p_token)).token_hash is null then return false; end if;
  perform public.tet1_session_touch(p_token);
  return true;
end;
$$;

create or replace function public.tet1_session_end(p_token text)
returns void language plpgsql security definer set search_path = public as $$
declare r public.tet1_sessions;
begin
  r := public.tet1_session_row(p_token);
  if r.token_hash is null then return; end if;
  perform public.tet1_audit_add(public.tet1_actor(p_token), 'logout', null);
  delete from public.tet1_sessions where token_hash = r.token_hash;
end;
$$;

-- המחנך מנתק את כל המדריכים והתלמידים מכל המכשירים
create or replace function public.tet1_sessions_end_all()
returns int language plpgsql security definer set search_path = public as $$
declare n int;
begin
  if not public.tet1_is_teacher() then raise exception 'no access' using errcode = '42501'; end if;
  delete from public.tet1_sessions;
  get diagnostics n = row_count;
  delete from public.tet1_passkeys where role in ('counselor', 'student');
  perform public.tet1_audit_add(public.tet1_staff_title(), 'end all sessions', n::text);
  return n;
end;
$$;

-- כניסה של המחנך נרשמת ביומן
create or replace function public.tet1_teacher_mark_login()
returns void language plpgsql security definer set search_path = public as $$
begin
  if public.tet1_is_teacher() then perform public.tet1_audit_add(public.tet1_staff_title(), 'login', null); end if;
end;
$$;

-- יומן פעולות: רק המחנך רואה
create or replace function public.tet1_audit_list()
returns setof public.tet1_audit language plpgsql security definer set search_path = public as $$
begin
  if not public.tet1_is_teacher() then return; end if;
  return query select * from public.tet1_audit order by at desc limit 500;
end;
$$;

revoke all on function public.tet1_session_start(text, text) from public;
revoke all on function public.tet1_session_info(text) from public;
revoke all on function public.tet1_session_ping(text) from public;
revoke all on function public.tet1_session_end(text) from public;
revoke all on function public.tet1_sessions_end_all() from public, anon;
revoke all on function public.tet1_teacher_mark_login() from public, anon;
revoke all on function public.tet1_audit_list() from public, anon;
grant execute on function public.tet1_session_start(text, text) to anon, authenticated;
grant execute on function public.tet1_session_info(text) to anon, authenticated;
grant execute on function public.tet1_session_ping(text) to anon, authenticated;
grant execute on function public.tet1_session_end(text) to anon, authenticated;
grant execute on function public.tet1_sessions_end_all() to authenticated;
grant execute on function public.tet1_teacher_mark_login() to authenticated;
grant execute on function public.tet1_audit_list() to authenticated;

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

drop function if exists public.tet1_merge_doc(text, text, text, jsonb);
create or replace function public.tet1_merge_doc(p_code text, p_col text, p_id text, p_patch jsonb)
returns text language plpgsql security definer set search_path = public as $$
begin
  if not public.tet1_is_teacher() then
    perform public.tet1_guard();
    if public.tet1_session_role(p_code) is distinct from 'counselor' then
      perform public.tet1_note_fail();
      perform public.tet1_audit_add('לא מזוהה', 'denied: write', p_col || '/' || coalesce(p_id, ''));
      return 'denied';
    end if;
    perform public.tet1_session_touch(p_code);
  end if;
  if p_col not in ('daily_records', 'weekly_dorm', 'weekly_friends', 'chavruta_records', 'class_meta') then
    raise exception 'invalid collection %', p_col;
  end if;
  if p_col = 'class_meta' and p_id not in ('partners', 'roster', 'leaderboard') then
    raise exception 'invalid document %', p_id;
  end if;
  if p_col = 'class_meta' and p_id = 'roster' and not public.tet1_is_teacher() then
    raise exception 'only the teacher can manage students' using errcode = '42501';
  end if;
  insert into public.tet1_docs (col, id, data) values (p_col, p_id, p_patch)
  on conflict (col, id) do update
    set data = public.tet1_jsonb_deep_merge(public.tet1_docs.data, excluded.data), updated_at = now();
  if p_id <> 'leaderboard' then
    perform public.tet1_audit_add(public.tet1_actor(p_code), 'write', p_col || '/' || p_id || ': ' ||
      coalesce((select string_agg(k || '.' || coalesce((select string_agg(k2, ',') from jsonb_object_keys(case when jsonb_typeof(v) = 'object' then v else '{}'::jsonb end) k2), ''), ' ')
                from jsonb_each(coalesce(p_patch->'students', p_patch->'map', '{}'::jsonb)) e(k, v)), ''));
  end if;
  return 'ok';
end;
$$;

-- גרסה ישנה (שינוי קוד מחנך) – מבוטלת
drop function if exists public.tet1_set_codes(text, text, text);

-- שינוי קוד המדריך: רק מחנך מחובר
drop function if exists public.tet1_set_counselor_code(text);
-- הוספת מדריך או החלפת הקוד שלו (מחנך / מנהל בלבד)
create or replace function public.tet1_set_counselor_code(p_name text, p_code text)
returns void language plpgsql security definer set search_path = public, extensions as $$
declare c text := public.tet1_normalize_code(p_code); n text := btrim(coalesce(p_name, ''));
begin
  if not public.tet1_is_teacher() then
    raise exception 'only the teacher can change codes' using errcode = '42501';
  end if;
  if length(n) < 1 or length(n) > 30 then raise exception 'name required' using errcode = '22023'; end if;
  -- מדיניות סיסמאות: לפחות 8 תווים, אותיות וספרות
  if length(c) < 8 or c !~ '[A-Z]' or c !~ '[0-9]' then
    raise exception 'weak code: at least 8 characters with letters and digits' using errcode = '22023';
  end if;
  if exists (select 1 from public.tet1_counselor_codes where name <> n and code_hash = extensions.crypt(c, code_hash))
     or exists (select 1 from public.tet1_student_codes where code_hash = extensions.crypt(c, code_hash)) then
    raise exception 'code in use' using errcode = '23505';
  end if;
  insert into public.tet1_counselor_codes (name, code_hash) values (n, extensions.crypt(c, extensions.gen_salt('bf')))
  on conflict (name) do update set code_hash = excluded.code_hash;
  delete from public.tet1_sessions where role = 'counselor' and counselor = n;
  delete from public.tet1_passkeys where role = 'counselor' and counselor = n;
  perform public.tet1_audit_add(public.tet1_staff_title(), 'counselor code changed', n);
end;
$$;

create or replace function public.tet1_delete_counselor(p_name text)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.tet1_is_teacher() then raise exception 'only the teacher' using errcode = '42501'; end if;
  delete from public.tet1_counselor_codes where name = p_name;
  delete from public.tet1_sessions where role = 'counselor' and counselor = p_name;
  delete from public.tet1_passkeys where role = 'counselor' and counselor = p_name;
  perform public.tet1_audit_add(public.tet1_staff_title(), 'counselor deleted', p_name);
end;
$$;

create or replace function public.tet1_list_counselors()
returns setof text language sql stable security definer set search_path = public as $$
  select name from public.tet1_counselor_codes where public.tet1_is_teacher() order by name
$$;
revoke all on function public.tet1_delete_counselor(text) from public, anon;
revoke all on function public.tet1_list_counselors() from public, anon;
grant execute on function public.tet1_delete_counselor(text) to authenticated;
grant execute on function public.tet1_list_counselors() to authenticated;

-- ===== קודי תלמידים: לכל תלמיד קוד אישי (שמור מוצפן) =====
create table if not exists public.tet1_student_codes (
  student_id text primary key,
  code_hash  text not null
);
alter table public.tet1_student_codes enable row level security;
revoke all on public.tet1_student_codes from anon, authenticated;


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
    -- מחולל מאובטח (לא random())
    c := (100000 + (('x' || encode(extensions.gen_random_bytes(4), 'hex'))::bit(32)::bigint % 900000))::text;
    exit when not exists (select 1 from public.tet1_student_codes where code_hash = extensions.crypt(c, code_hash));
  end loop;
  insert into public.tet1_student_codes (student_id, code_hash) values (p_student_id, extensions.crypt(c, extensions.gen_salt('bf')))
  on conflict (student_id) do update set code_hash = excluded.code_hash;
  delete from public.tet1_sessions where student_id = p_student_id;
  delete from public.tet1_passkeys where role = 'student' and student_id = p_student_id;
  perform public.tet1_audit_add(public.tet1_staff_title(), 'student code reset', p_student_id);
  return c;
end;
$$;

-- ===== הרשאות =====
alter table public.tet1_docs enable row level security;
revoke insert, update, delete, truncate, references, trigger on public.tet1_docs from anon, authenticated;
-- אין קריאה ישירה לטבלה: הנתונים נקראים רק דרך tet1_read, לפי תפקיד (הצורך לדעת)
revoke select on public.tet1_docs from anon, authenticated;
drop policy if exists "tet1 read docs" on public.tet1_docs;
drop function if exists public.tet1_login(text);
drop function if exists public.tet1_student_login(text);

revoke all on function public.tet1_role_for(text) from public, anon, authenticated;
revoke all on function public.tet1_merge_doc(text, text, text, jsonb) from public;
revoke all on function public.tet1_set_counselor_code(text, text) from public;
revoke all on function public.tet1_is_teacher() from public, anon, authenticated;
revoke all on function public.tet1_whoami() from public;
grant execute on function public.tet1_whoami() to anon, authenticated;
grant execute on function public.tet1_merge_doc(text, text, text, jsonb) to anon, authenticated;
revoke all on function public.tet1_set_counselor_code(text, text) from anon;
grant execute on function public.tet1_set_counselor_code(text, text) to authenticated;
revoke all on function public.tet1_reset_student_code(text) from public;
revoke all on function public.tet1_reset_student_code(text) from anon;
grant execute on function public.tet1_reset_student_code(text) to authenticated;

-- מחיקת קוד של תלמיד שהוסר (מחנך בלבד)
create or replace function public.tet1_delete_student_code(p_student_id text)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.tet1_is_teacher() then
    raise exception 'only the teacher can delete codes' using errcode = '42501';
  end if;
  delete from public.tet1_student_codes where student_id = p_student_id;
  delete from public.tet1_sessions where student_id = p_student_id;
  delete from public.tet1_passkeys where role = 'student' and student_id = p_student_id;
  perform public.tet1_audit_add(public.tet1_staff_title(), 'student code deleted', p_student_id);
end;
$$;
revoke all on function public.tet1_delete_student_code(text) from public;
revoke all on function public.tet1_delete_student_code(text) from anon;
grant execute on function public.tet1_delete_student_code(text) to authenticated;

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

-- רק המחנך (הרב) רואה ועורך תיקים אישיים
create or replace function public.tet1_file_author(p_code text)
returns text language plpgsql stable security definer set search_path = public as $$
begin
  if public.tet1_is_teacher() then return public.tet1_staff_title(); end if;
  return null;
end;
$$;
revoke all on function public.tet1_file_author(text) from public, anon, authenticated;

-- ===== חומות הגנה לתיקים האישיים =====
-- יומן גישה: כל פתיחה / שינוי / ניסיון חסום נרשם עם כתובת ומכשיר
create table if not exists public.tet1_file_audit (
  id     bigserial primary key,
  at     timestamptz not null default now(),
  action text not null,
  ip     text,
  ua     text
);
alter table public.tet1_file_audit enable row level security;
revoke all on table public.tet1_file_audit from public, anon, authenticated;

create or replace function public.tet1_file_log(p_action text)
returns void language plpgsql security definer set search_path = public as $$
declare h json;
begin
  begin h := nullif(current_setting('request.headers', true), '')::json; exception when others then h := null; end;
  insert into public.tet1_file_audit (action, ip, ua)
  values (p_action, public.tet1_client_ip(), left(coalesce(h->>'user-agent', ''), 300));
  perform set_config('tet1.purge', 'on', true);
  delete from public.tet1_file_audit where at < now() - interval '2 years';
  perform set_config('tet1.purge', 'off', true);
end;
$$;
revoke all on function public.tet1_file_log(text) from public, anon, authenticated;
drop trigger if exists tet1_file_audit_protect on public.tet1_file_audit;
create trigger tet1_file_audit_protect before update or delete on public.tet1_file_audit
  for each row execute function public.tet1_log_protect();
drop trigger if exists tet1_file_audit_no_truncate on public.tet1_file_audit;
create trigger tet1_file_audit_no_truncate before truncate on public.tet1_file_audit
  for each statement execute function public.tet1_log_protect();

-- כספת: מלח ומאמת לסיסמה של הרב (הסיסמה עצמה לא נשמרת בשום מקום)
create table if not exists public.tet1_file_vault (
  id         int primary key default 1 check (id = 1),
  salt       text not null,
  verifier   jsonb not null,
  created_at timestamptz not null default now()
);
alter table public.tet1_file_vault enable row level security;
revoke all on table public.tet1_file_vault from public, anon, authenticated;

create or replace function public.tet1_vault_get()
returns jsonb language plpgsql security definer set search_path = public as $$
declare r jsonb;
begin
  if not public.tet1_is_teacher() then
    perform public.tet1_guard();
    perform public.tet1_note_fail();
    perform public.tet1_file_log('denied: vault');
    return null;
  end if;
  select jsonb_build_object('salt', salt, 'verifier', verifier) into r from public.tet1_file_vault where id = 1;
  return coalesce(r, '{}'::jsonb);
end;
$$;

create or replace function public.tet1_vault_set(p_salt text, p_verifier jsonb, p_reset boolean)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.tet1_is_teacher() then
    raise exception 'no access' using errcode = '42501';
  end if;
  if exists (select 1 from public.tet1_file_vault) and not coalesce(p_reset, false) then
    raise exception 'vault already set';
  end if;
  if coalesce(p_reset, false) then
    delete from public.tet1_file_entries;
    perform public.tet1_file_log('reset: all files deleted');
  else
    perform public.tet1_file_log('vault created');
  end if;
  insert into public.tet1_file_vault (id, salt, verifier) values (1, p_salt, p_verifier)
  on conflict (id) do update set salt = excluded.salt, verifier = excluded.verifier, created_at = now();
end;
$$;

create or replace function public.tet1_vault_event(p_action text)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.tet1_is_teacher() then return; end if;
  if p_action not in ('unlock', 'wrong password', 'lock', 'logout all devices') then return; end if;
  perform public.tet1_file_log(p_action);
end;
$$;

create or replace function public.tet1_file_audit_list()
returns setof public.tet1_file_audit language plpgsql security definer set search_path = public as $$
begin
  if not public.tet1_is_teacher() then return; end if;
  return query select * from public.tet1_file_audit order by at desc limit 100;
end;
$$;

revoke all on function public.tet1_vault_get() from public, anon;
revoke all on function public.tet1_vault_set(text, jsonb, boolean) from public, anon;
revoke all on function public.tet1_vault_event(text) from public, anon;
revoke all on function public.tet1_file_audit_list() from public, anon;
grant execute on function public.tet1_vault_get() to authenticated;
grant execute on function public.tet1_vault_set(text, jsonb, boolean) to authenticated;
grant execute on function public.tet1_vault_event(text) to authenticated;
grant execute on function public.tet1_file_audit_list() to authenticated;

create or replace function public.tet1_file_list(p_code text)
returns setof public.tet1_file_entries language plpgsql security definer set search_path = public as $$
begin
  if public.tet1_file_author(p_code) is null then
    perform public.tet1_guard();
    perform public.tet1_note_fail();
    perform public.tet1_file_log('denied: list');
    return;
  end if;
  perform public.tet1_file_log('open');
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
  -- חומה: התוכן חייב להגיע מוצפן מהמכשיר של הרב
  if p_body is null or not (p_body ? 'ct' and p_body ? 'iv') then
    raise exception 'content must be encrypted';
  end if;
  perform public.tet1_file_log(case when p_id is null then 'add' else 'edit' end);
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
  perform public.tet1_file_log('delete');
  delete from public.tet1_file_entries where id = p_id;
end;
$$;

revoke all on function public.tet1_file_list(text) from public;
revoke all on function public.tet1_file_save(text, uuid, text, text, date, jsonb) from public;
revoke all on function public.tet1_file_delete(text, uuid) from public;
revoke all on function public.tet1_file_list(text) from anon;
grant execute on function public.tet1_file_list(text) to authenticated;
revoke all on function public.tet1_file_save(text, uuid, text, text, date, jsonb) from anon;
grant execute on function public.tet1_file_save(text, uuid, text, text, date, jsonb) to authenticated;
revoke all on function public.tet1_file_delete(text, uuid) from anon;
grant execute on function public.tet1_file_delete(text, uuid) to authenticated;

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
returns text language sql stable security definer set search_path = public as $$
  select r.student_id from public.tet1_session_row(p_code) r
  join public.tet1_student_editors e on e.student_id = r.student_id
  where r.role = 'student'
$$;
revoke all on function public.tet1_editor_for(text) from public, anon, authenticated;


drop function if exists public.tet1_student_is_editor(text);
drop function if exists public.tet1_student_set(text, date, text, text, text);
create or replace function public.tet1_student_set(p_code text, p_date date, p_student_id text, p_field text, p_value text)
returns text language plpgsql security definer set search_path = public as $$
declare
  actor text := public.tet1_editor_for(p_code);
  old text;
  v text := coalesce(p_value, '');
begin
  if actor is null then
    perform public.tet1_guard();
    perform public.tet1_note_fail();
    return 'denied';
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
  perform public.tet1_session_touch(p_code);
  perform public.tet1_audit_add('תלמיד ' || actor, 'write', 'daily_records/' || p_date || ': ' || p_student_id || '.' || p_field);
  return 'ok';
end;
$$;

create or replace function public.tet1_change_log_list(p_code text)
returns setof public.tet1_change_log language plpgsql security definer set search_path = public as $$
begin
  if not public.tet1_is_teacher() then
    perform public.tet1_guard();
    if public.tet1_session_role(p_code) is distinct from 'counselor' then
      perform public.tet1_note_fail();
      return;
    end if;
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
  perform public.tet1_audit_add(public.tet1_staff_title(), case when p_on then 'editor on' else 'editor off' end, p_student_id);
end;
$$;

revoke all on function public.tet1_student_set(text, date, text, text, text) from public;
revoke all on function public.tet1_change_log_list(text) from public;
revoke all on function public.tet1_list_student_editors() from public;
revoke all on function public.tet1_set_student_editor(text, boolean) from public;
grant execute on function public.tet1_student_set(text, date, text, text, text) to anon, authenticated;
grant execute on function public.tet1_change_log_list(text) to anon, authenticated;
revoke all on function public.tet1_list_student_editors() from anon;
grant execute on function public.tet1_list_student_editors() to authenticated;
revoke all on function public.tet1_set_student_editor(text, boolean) from anon;
grant execute on function public.tet1_set_student_editor(text, boolean) to authenticated;

-- ===== יומן הרב + התראות (יום לפני / שעה לפני / בבוקר) =====
create table if not exists public.tet1_events (
  id             uuid primary key default gen_random_uuid(),
  title          text not null check (length(title) between 1 and 200),
  event_at       timestamptz not null,
  place          text not null default '',
  notes          text not null default '',
  remind_day     boolean not null default true,
  remind_hour    boolean not null default true,
  remind_morning boolean not null default false,
  sent_day       timestamptz,
  sent_hour      timestamptz,
  sent_morning   timestamptz,
  created_at     timestamptz not null default now(),
  updated_at     timestamptz not null default now()
);
create index if not exists tet1_events_at on public.tet1_events (event_at);
alter table public.tet1_events enable row level security;
revoke all on table public.tet1_events from public, anon, authenticated;

create table if not exists public.tet1_push_subs (
  endpoint   text primary key,
  p256dh     text not null,
  auth       text not null,
  ua         text,
  created_at timestamptz not null default now()
);
alter table public.tet1_push_subs enable row level security;
revoke all on table public.tet1_push_subs from public, anon, authenticated;

create table if not exists public.tet1_push_tests (
  id         bigserial primary key,
  created_at timestamptz not null default now(),
  sent_at    timestamptz
);
alter table public.tet1_push_tests enable row level security;
revoke all on table public.tet1_push_tests from public, anon, authenticated;

create or replace function public.tet1_events_list()
returns setof public.tet1_events language plpgsql security definer set search_path = public as $$
begin
  if not public.tet1_is_teacher() then return; end if;
  return query select * from public.tet1_events where event_at > now() - interval '120 days' order by event_at;
end;
$$;

create or replace function public.tet1_event_save(p_id uuid, p_title text, p_at timestamptz, p_place text, p_notes text,
                                                  p_day boolean, p_hour boolean, p_morning boolean)
returns public.tet1_events language plpgsql security definer set search_path = public as $$
declare r public.tet1_events;
begin
  if not public.tet1_is_teacher() then
    raise exception 'no access' using errcode = '42501';
  end if;
  if p_id is null then
    insert into public.tet1_events (title, event_at, place, notes, remind_day, remind_hour, remind_morning)
    values (trim(p_title), p_at, coalesce(trim(p_place), ''), coalesce(trim(p_notes), ''), coalesce(p_day, false), coalesce(p_hour, false), coalesce(p_morning, false))
    returning * into r;
  else
    update public.tet1_events set
      title = trim(p_title), place = coalesce(trim(p_place), ''), notes = coalesce(trim(p_notes), ''),
      remind_day = coalesce(p_day, false), remind_hour = coalesce(p_hour, false), remind_morning = coalesce(p_morning, false),
      sent_day = case when event_at = p_at then sent_day end,
      sent_hour = case when event_at = p_at then sent_hour end,
      sent_morning = case when event_at = p_at then sent_morning end,
      event_at = p_at, updated_at = now()
    where id = p_id returning * into r;
    if r.id is null then raise exception 'event not found'; end if;
  end if;
  perform public.tet1_audit_add(public.tet1_staff_title(), case when p_id is null then 'event added' else 'event edited' end, null);
  return r;
end;
$$;

create or replace function public.tet1_event_delete(p_id uuid)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.tet1_is_teacher() then
    raise exception 'no access' using errcode = '42501';
  end if;
  delete from public.tet1_events where id = p_id;
  perform public.tet1_audit_add(public.tet1_staff_title(), 'event deleted', null);
end;
$$;

create or replace function public.tet1_push_subscribe(p_endpoint text, p_p256dh text, p_auth text)
returns void language plpgsql security definer set search_path = public as $$
declare h json;
begin
  if not public.tet1_is_teacher() then
    raise exception 'no access' using errcode = '42501';
  end if;
  if p_endpoint !~ '^https://' then raise exception 'invalid endpoint'; end if;
  begin h := nullif(current_setting('request.headers', true), '')::json; exception when others then h := null; end;
  insert into public.tet1_push_subs (endpoint, p256dh, auth, ua) values (p_endpoint, p_p256dh, p_auth, left(coalesce(h->>'user-agent', ''), 300))
  on conflict (endpoint) do update set p256dh = excluded.p256dh, auth = excluded.auth, ua = excluded.ua;
end;
$$;

create or replace function public.tet1_push_unsubscribe(p_endpoint text)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.tet1_is_teacher() then
    raise exception 'no access' using errcode = '42501';
  end if;
  delete from public.tet1_push_subs where endpoint = p_endpoint;
end;
$$;

create or replace function public.tet1_push_status(p_endpoint text)
returns boolean language plpgsql security definer set search_path = public as $$
begin
  if not public.tet1_is_teacher() then return false; end if;
  return exists (select 1 from public.tet1_push_subs where endpoint = p_endpoint);
end;
$$;

create or replace function public.tet1_push_request_test()
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.tet1_is_teacher() then
    raise exception 'no access' using errcode = '42501';
  end if;
  insert into public.tet1_push_tests default values;
end;
$$;

-- מחושב ע"י השרת בלבד (service_role): מה צריך לשלוח עכשיו. מסמן כנשלח מיד.
-- תזכורת שהזמן שלה עבר ביותר מ-30 דקות (למשל אירוע שנוסף ברגע האחרון) מסומנת בלי לשלוח.
create or replace function public.tet1_due_reminders()
returns table (kind text, title text, body text, tag text) language plpgsql security definer set search_path = public as $$
declare
  e record;
  t timestamptz;
  hhmm text;
  extra text;
begin
  for e in select * from public.tet1_events where event_at > now() and event_at < now() + interval '2 days' loop
    hhmm := to_char(e.event_at at time zone 'Asia/Jerusalem', 'HH24:MI');
    extra := hhmm || case when e.place <> '' then ' · ' || e.place else '' end || case when e.notes <> '' then ' · ' || e.notes else '' end;
    if e.remind_day and e.sent_day is null and now() >= e.event_at - interval '1 day' then
      update public.tet1_events set sent_day = now() where id = e.id;
      if now() < e.event_at - interval '1 day' + interval '30 minutes' then
        kind := 'day'; title := 'מחר: ' || e.title; body := extra; tag := e.id::text || '-day'; return next;
      end if;
    end if;
    t := ((e.event_at at time zone 'Asia/Jerusalem')::date + time '08:00') at time zone 'Asia/Jerusalem';
    if e.remind_morning and e.sent_morning is null and now() >= t and t < e.event_at - interval '1 hour' then
      update public.tet1_events set sent_morning = now() where id = e.id;
      if now() < t + interval '30 minutes' then
        kind := 'morning'; title := 'היום: ' || e.title; body := extra; tag := e.id::text || '-morning'; return next;
      end if;
    end if;
    if e.remind_hour and e.sent_hour is null and now() >= e.event_at - interval '1 hour' then
      update public.tet1_events set sent_hour = now() where id = e.id;
      if now() < e.event_at - interval '1 hour' + interval '30 minutes' then
        kind := 'hour'; title := 'בעוד שעה: ' || e.title; body := extra; tag := e.id::text || '-hour'; return next;
      end if;
    end if;
  end loop;
  if exists (select 1 from public.tet1_push_tests where sent_at is null and created_at > now() - interval '10 minutes') then
    update public.tet1_push_tests set sent_at = now() where sent_at is null;
    kind := 'test'; title := 'ט''1 · התראת ניסיון'; body := 'ההתראות עובדות ✓'; tag := 'test'; return next;
  end if;
end;
$$;

create or replace function public.tet1_push_targets()
returns setof public.tet1_push_subs language sql security definer set search_path = public as $$
  select * from public.tet1_push_subs;
$$;

create or replace function public.tet1_push_remove(p_endpoint text)
returns void language sql security definer set search_path = public as $$
  delete from public.tet1_push_subs where endpoint = p_endpoint;
$$;

revoke all on function public.tet1_events_list() from public, anon;
revoke all on function public.tet1_event_save(uuid, text, timestamptz, text, text, boolean, boolean, boolean) from public, anon;
revoke all on function public.tet1_event_delete(uuid) from public, anon;
revoke all on function public.tet1_push_subscribe(text, text, text) from public, anon;
revoke all on function public.tet1_push_unsubscribe(text) from public, anon;
revoke all on function public.tet1_push_status(text) from public, anon;
revoke all on function public.tet1_push_request_test() from public, anon;
grant execute on function public.tet1_events_list() to authenticated;
grant execute on function public.tet1_event_save(uuid, text, timestamptz, text, text, boolean, boolean, boolean) to authenticated;
grant execute on function public.tet1_event_delete(uuid) to authenticated;
grant execute on function public.tet1_push_subscribe(text, text, text) to authenticated;
grant execute on function public.tet1_push_unsubscribe(text) to authenticated;
grant execute on function public.tet1_push_status(text) to authenticated;
grant execute on function public.tet1_push_request_test() to authenticated;
revoke all on function public.tet1_due_reminders() from public, anon, authenticated;
revoke all on function public.tet1_push_targets() from public, anon, authenticated;
revoke all on function public.tet1_push_remove(text) from public, anon, authenticated;
do $$ begin
  if exists (select 1 from pg_roles where rolname = 'service_role') then
    grant execute on function public.tet1_due_reminders() to service_role;
    grant execute on function public.tet1_push_targets() to service_role;
    grant execute on function public.tet1_push_remove(text) to service_role;
  end if;
end $$;


-- ===== כניסה ביומטרית: פונקציות לשרת בלבד (Edge Function tet1-passkey) =====
-- מי מחובר לפי אסימון (לרישום טביעת אצבע)
create or replace function public.tet1_passkey_identity(p_token text)
returns jsonb language plpgsql stable security definer set search_path = public as $$
declare r public.tet1_sessions;
begin
  r := public.tet1_session_row(p_token);
  if r.token_hash is null then return null; end if;
  return jsonb_build_object('role', r.role, 'student_id', r.student_id, 'counselor', r.counselor);
end;
$$;

-- פתיחת חיבור אחרי אימות ביומטרי מוצלח (מדריך / תלמיד)
drop function if exists public.tet1_session_issue(text, text, text, text);
create or replace function public.tet1_session_issue(p_role text, p_student_id text, p_ip text, p_ua text, p_counselor text default null)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare tok text;
begin
  if p_role = 'counselor' then
    if not exists (select 1 from public.tet1_counselor_codes where name = p_counselor) then return null; end if;
  elsif p_role = 'student' then
    if not exists (select 1 from public.tet1_student_codes where student_id = p_student_id) then return null; end if;
  else
    return null;
  end if;
  tok := 'S.' || translate(encode(extensions.gen_random_bytes(32), 'base64'), '+/=', '-_');
  insert into public.tet1_sessions (token_hash, role, student_id, counselor, ip, ua)
  values (public.tet1_hash_token(tok), p_role, case when p_role = 'student' then p_student_id end,
          case when p_role = 'counselor' then p_counselor end, left(p_ip, 60), left(p_ua, 300));
  insert into public.tet1_audit (actor, action, detail, ip, ua)
  values (case when p_role = 'counselor' then 'מדריך ' || p_counselor else 'תלמיד ' || p_student_id end, 'login', 'biometric', left(p_ip, 60), left(p_ua, 300));
  return jsonb_build_object('role', p_role, 'token', tok, 'student_id', case when p_role = 'student' then p_student_id end,
    'counselor', case when p_role = 'counselor' then p_counselor end,
    'editor', exists (select 1 from public.tet1_student_editors e where e.student_id = p_student_id));
end;
$$;

create or replace function public.tet1_passkey_log(p_actor text, p_action text, p_detail text, p_ip text, p_ua text)
returns void language sql security definer set search_path = public as $$
  insert into public.tet1_audit (actor, action, detail, ip, ua) values (left(p_actor, 60), left(p_action, 80), left(p_detail, 300), left(p_ip, 60), left(p_ua, 300))
$$;

revoke all on function public.tet1_passkey_identity(text) from public, anon, authenticated;
revoke all on function public.tet1_session_issue(text, text, text, text, text) from public, anon, authenticated;
revoke all on function public.tet1_passkey_log(text, text, text, text, text) from public, anon, authenticated;
do $$ begin
  if exists (select 1 from pg_roles where rolname = 'service_role') then
    grant execute on function public.tet1_passkey_identity(text) to service_role;
    grant execute on function public.tet1_session_issue(text, text, text, text, text) to service_role;
    grant execute on function public.tet1_passkey_log(text, text, text, text, text) to service_role;
  end if;
end $$;

-- כניסה ביומטרית מהירה: שתי קריאות לבסיס הנתונים בלבד בכל כניסה
create or replace function public.tet1_passkey_begin(p_id text, p_challenge text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare pk jsonb;
begin
  delete from public.tet1_webauthn_challenges where created_at < now() - interval '10 minutes';
  insert into public.tet1_webauthn_challenges (challenge, kind) values (p_challenge, 'auth') on conflict do nothing;
  if not found then return jsonb_build_object('error', 'replay'); end if;
  select to_jsonb(p) into pk from public.tet1_passkeys p where p.id = p_id;
  return coalesce(pk, jsonb_build_object('error', 'unknown'));
end;
$$;

create or replace function public.tet1_passkey_finish(p_id text, p_counter bigint, p_ip text, p_ua text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare r public.tet1_passkeys; ses jsonb;
begin
  update public.tet1_passkeys set counter = p_counter, last_used = now() where id = p_id returning * into r;
  if r.id is null then return jsonb_build_object('error', 'unknown'); end if;
  if r.role = 'teacher' then
    if not exists (select 1 from public.tet1_teachers where email = r.email) then return jsonb_build_object('error', 'not allowed'); end if;
    insert into public.tet1_audit (actor, action, detail, ip, ua)
    values ((select title from public.tet1_teachers where email = r.email), 'login', 'biometric', left(p_ip, 60), left(p_ua, 300));
    return jsonb_build_object('role', 'teacher', 'email', r.email);
  end if;
  ses := public.tet1_session_issue(r.role, r.student_id, p_ip, p_ua, r.counselor);
  if ses is null then
    delete from public.tet1_passkeys where id = p_id;
    return jsonb_build_object('error', 'not allowed');
  end if;
  return ses;
end;
$$;

revoke all on function public.tet1_passkey_begin(text, text) from public, anon, authenticated;
revoke all on function public.tet1_passkey_finish(text, bigint, text, text) from public, anon, authenticated;
do $$ begin
  if exists (select 1 from pg_roles where rolname = 'service_role') then
    grant execute on function public.tet1_passkey_begin(text, text) to service_role;
    grant execute on function public.tet1_passkey_finish(text, bigint, text, text) to service_role;
  end if;
end $$;

-- המחנך: כמה מכשירים רשומים לכניסה ביומטרית, ומחיקה
create or replace function public.tet1_passkeys_summary()
returns jsonb language plpgsql stable security definer set search_path = public as $$
begin
  if not public.tet1_is_teacher() then return null; end if;
  return jsonb_build_object(
    'teacher', (select count(*) from public.tet1_passkeys where role = 'teacher'),
    'counselor', (select count(*) from public.tet1_passkeys where role = 'counselor'),
    'student', (select count(*) from public.tet1_passkeys where role = 'student'));
end;
$$;
create or replace function public.tet1_passkeys_clear(p_scope text)
returns int language plpgsql security definer set search_path = public as $$
declare n int;
begin
  if not public.tet1_is_teacher() then raise exception 'no access' using errcode = '42501'; end if;
  if p_scope = 'teacher' then delete from public.tet1_passkeys where role = 'teacher';
  elsif p_scope = 'all' then delete from public.tet1_passkeys;
  else raise exception 'invalid scope'; end if;
  get diagnostics n = row_count;
  perform public.tet1_audit_add(public.tet1_staff_title(), 'passkeys cleared', p_scope || ': ' || n);
  return n;
end;
$$;
revoke all on function public.tet1_passkeys_summary() from public, anon;
revoke all on function public.tet1_passkeys_clear(text) from public, anon;
grant execute on function public.tet1_passkeys_summary() to authenticated;
grant execute on function public.tet1_passkeys_clear(text) to authenticated;

-- ===== קריאת נתונים לפי תפקיד (במקום קריאה ציבורית) =====
-- מחנך ומדריך: כל נתוני הכיתה. תלמיד: רק הנתונים שלו, רשימת השמות והטבלה של 10 הראשונים.
-- תלמיד אחראי: בנוסף רואה את סימוני התפילות וההתנהגות בשיעור של כל הכיתה (רק את מה שהוא מסמן)
create or replace function public.tet1_read(p_token text, p_since timestamptz default null)
returns table (col text, id text, data jsonb, updated_at timestamptz)
language plpgsql stable security definer set search_path = public as $$
declare r public.tet1_sessions; sid text; ed boolean;
begin
  if not public.tet1_is_teacher() then
    r := public.tet1_session_row(p_token);
    if r.token_hash is null then raise exception 'not signed in' using errcode = '42501'; end if;
  end if;
  if public.tet1_is_teacher() or r.role = 'counselor' then
    return query select d.col, d.id, d.data, d.updated_at from public.tet1_docs d
      where p_since is null or d.updated_at > p_since;
    return;
  end if;
  sid := r.student_id;
  ed := exists (select 1 from public.tet1_student_editors e where e.student_id = sid);
  return query
  select d.col, d.id,
    case
      when d.col = 'class_meta' and d.id in ('roster', 'leaderboard') then d.data
      when d.col = 'class_meta' and d.id = 'partners' then
        jsonb_build_object('map', jsonb_strip_nulls(jsonb_build_object(sid, d.data->'map'->sid)))
      when d.col = 'class_meta' then '{}'::jsonb
      when d.col = 'daily_records' and ed then
        (d.data - 'students') || jsonb_build_object('students', (
          select coalesce(jsonb_object_agg(k, case when k = sid then v else jsonb_strip_nulls(jsonb_build_object(
                   'shacharit', v->'shacharit', 'mincha', v->'mincha', 'lessons', v->'lessons', '_by', v->'_by')) end), '{}'::jsonb)
          from jsonb_each(case when jsonb_typeof(d.data->'students') = 'object' then d.data->'students' else '{}'::jsonb end) e(k, v)))
      else
        (d.data - 'students') || jsonb_build_object('students', jsonb_strip_nulls(jsonb_build_object(sid, d.data->'students'->sid)))
    end,
    d.updated_at
  from public.tet1_docs d
  where p_since is null or d.updated_at > p_since;
end;
$$;
revoke all on function public.tet1_read(text, timestamptz) from public;
grant execute on function public.tet1_read(text, timestamptz) to anon, authenticated;

-- הטבלה לא נשלחת יותר בזמן אמת לכולם
do $$ begin
  alter publication supabase_realtime drop table public.tet1_docs;
exception when undefined_object or undefined_table then null;
end $$;

-- ===== תזמון שליחת התראות: כל דקה (הסוד נשמר ב-Vault של Supabase, לא בקוד) =====
-- לפני הפעלה ראשונה: select vault.create_secret('<סוד אקראי>', 'tet1_cron_secret');
-- ולהגדיר את אותו סוד כ-TET1_CRON_SECRET בפונקציה tet1-reminders.
do $$
begin
  if exists (select 1 from pg_extension where extname = 'pg_cron')
     and exists (select 1 from pg_extension where extname = 'pg_net') then
    perform cron.schedule('tet1-reminders', '* * * * *', $job$
      select net.http_post(
        url := 'https://sdkqmbkjpdupjhquacgi.supabase.co/functions/v1/tet1-reminders',
        headers := jsonb_build_object('Content-Type', 'application/json',
          'x-cron-secret', (select decrypted_secret from vault.decrypted_secrets where name = 'tet1_cron_secret')),
        body := '{}'::jsonb,
        timeout_milliseconds := 20000
      );
    $job$);
  end if;
end $$;

-- ===== טבלת 10 המצטיינים מחושבת בשרת אחרי כל סימון =====
-- (בעבר חושבה רק במכשיר של המחנך / המדריך, ולכן נתקעה כשרק תלמידים אחראים סימנו)
-- אותה נוסחה בדיוק כמו calculatePointsForRange באפליקציה.
create or replace function public.tet1_rec(p_col text, p_day date, p_sid text)
returns jsonb language sql stable security definer set search_path = public as $$
  select case when jsonb_typeof(data->'students'->p_sid) = 'object' then data->'students'->p_sid else '{}'::jsonb end
  from public.tet1_docs where col = p_col and id = to_char(p_day, 'YYYY-MM-DD')
$$;

create or replace function public.tet1_points(p_sid text, p_start date, p_end date)
returns numeric language plpgsql stable security definer set search_path = public as $$
declare d date := p_start; pts numeric := 0; rec jsonb; ch jsonb; sundays date[] := '{}'; s date; v text; ns int; exc boolean; b jsonb;
begin
  while d <= p_end loop
    if extract(dow from d) not in (5, 6) then
      rec := coalesce(public.tet1_rec('daily_records', d, p_sid), '{}');
      if rec->>'shacharit' = 'yes' then pts := pts + 1; end if;
      if rec->>'phoneMorning' = 'yes' then pts := pts + 1; elsif rec->>'phoneMorning' = 'no' then pts := pts - 5; end if;
      pts := pts + case rec->>'lessons' when 'good' then 1 when '1' then 1 when '2' then 2 when '3' then 3 when 'disturbance' then -0.5 else 0 end;
      b := rec->'bonus';
      if jsonb_typeof(b) = 'number' then pts := pts + (b #>> '{}')::numeric;
      elsif jsonb_typeof(b) = 'string' and btrim(b #>> '{}') ~ '^-?[0-9]+(\.[0-9]+)?$' then pts := pts + btrim(b #>> '{}')::numeric;
      end if;
      if rec->>'mincha' = 'yes' then pts := pts + 1; end if;
      if rec->>'phoneNight' = 'yes' then pts := pts + 1; end if;
      ch := coalesce(public.tet1_rec('chavruta_records', d, p_sid), '{}');
      if ch->>'dvarTorah' = 'yes' then pts := pts + 1; end if;
      s := d - extract(dow from d)::int;
      if not (s = any(sundays)) then sundays := sundays || s; end if;
    end if;
    d := d + 1;
  end loop;
  foreach s in array sundays loop
    select data->'students'->>p_sid into v from public.tet1_docs where col = 'weekly_dorm' and id = to_char(s, 'YYYY-MM-DD');
    if v in ('medium', 'good', 'excellent') then pts := pts + 1; end if;
    v := null;
    select data->'students'->>p_sid into v from public.tet1_docs where col = 'weekly_friends' and id = to_char(s, 'YYYY-MM-DD');
    if v = 'positive' then pts := pts + 1; elsif v = 'negative' then pts := pts - 1; end if;
    v := null;
    select count(*) filter (where coalesce(public.tet1_rec('daily_records', s + i, p_sid), '{}')->>'phoneNight' = 'yes'),
           bool_or(coalesce(public.tet1_rec('chavruta_records', s + i, p_sid), '{}')->>'quality' = 'excellent')
      into ns, exc from generate_series(0, 4) i;
    if ns = 5 then pts := pts + 1; end if;
    if exc then pts := pts + 1; end if;
  end loop;
  return greatest(0, round(pts, 1));
end;
$$;

create or replace function public.tet1_publish_leaderboard()
returns void language plpgsql security definer set search_path = public as $$
declare st date; en date; lb jsonb;
begin
  select min(id)::date into st from public.tet1_docs
  where col in ('daily_records', 'chavruta_records', 'weekly_dorm', 'weekly_friends') and id ~ '^\d{4}-\d{2}-\d{2}$';
  if st is null then return; end if;
  en := st + 25;
  with r as (
    select s.key as sid, public.tet1_points(s.key, st, en) as pts
    from public.tet1_docs d, jsonb_each(d.data->'students') s
    where d.col = 'class_meta' and d.id = 'roster' and coalesce(s.value->>'name', '') <> ''
      and coalesce((s.value->>'removed')::boolean, false) = false
  ), ranked as (
    select sid, pts, rank() over (order by pts desc) as place from r where pts > 0
  )
  select jsonb_build_object('start', to_char(st, 'YYYY-MM-DD'), 'end', to_char(en, 'YYYY-MM-DD'), 'firstDate', to_char(st, 'YYYY-MM-DD'),
         'rows', coalesce(jsonb_agg(jsonb_build_object('id', sid, 'pts', pts) order by pts desc, sid), '[]'::jsonb))
    into lb from ranked where place <= 10;
  insert into public.tet1_docs (col, id, data, updated_at) values ('class_meta', 'leaderboard', lb, now())
  on conflict (col, id) do update set data = excluded.data, updated_at = now()
  where public.tet1_docs.data is distinct from excluded.data;
end;
$$;

create or replace function public.tet1_leaderboard_trigger()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  perform public.tet1_publish_leaderboard();
  return null;
end;
$$;
drop trigger if exists tet1_leaderboard_refresh on public.tet1_docs;
create trigger tet1_leaderboard_refresh after insert or update on public.tet1_docs
  for each row when (new.col in ('daily_records', 'chavruta_records', 'weekly_dorm', 'weekly_friends', 'class_meta') and new.id <> 'leaderboard')
  execute function public.tet1_leaderboard_trigger();
revoke all on function public.tet1_rec(text, date, text) from public, anon, authenticated;
revoke all on function public.tet1_points(text, date, date) from public, anon, authenticated;
revoke all on function public.tet1_publish_leaderboard() from public, anon, authenticated;
revoke all on function public.tet1_leaderboard_trigger() from public, anon, authenticated;
select public.tet1_publish_leaderboard();
