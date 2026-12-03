-- הרץ את הקובץ הזה פעם אחת ב-Supabase: SQL Editor → New query → הדבק → Run

create table if not exists public.docs (
  col        text not null,
  id         text not null,
  data       jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now(),
  primary key (col, id)
);

-- מיזוג עמוק של JSON (כמו setDoc עם merge ב-Firebase), כדי ששני מכשירים שמעדכנים תלמידים שונים לא ידרסו זה את זה
create or replace function public.jsonb_deep_merge(a jsonb, b jsonb)
returns jsonb language sql immutable as $$
  select case
    when jsonb_typeof(a) = 'object' and jsonb_typeof(b) = 'object' then (
      select coalesce(jsonb_object_agg(k,
        case when a ? k and b ? k then public.jsonb_deep_merge(a -> k, b -> k)
             when b ? k then b -> k
             else a -> k end), '{}'::jsonb)
      from (select jsonb_object_keys(a) as k union select jsonb_object_keys(b)) keys
    )
    else b
  end
$$;

create or replace function public.merge_doc(p_col text, p_id text, p_patch jsonb)
returns void language plpgsql security definer set search_path = public as $$
begin
  if p_col not in ('daily_records', 'weekly_dorm', 'weekly_friends', 'chavruta_records', 'class_meta') then
    raise exception 'invalid collection %', p_col;
  end if;
  insert into public.docs (col, id, data) values (p_col, p_id, p_patch)
  on conflict (col, id) do update
    set data = public.jsonb_deep_merge(public.docs.data, excluded.data), updated_at = now();
end;
$$;

-- הרשאות: קריאה לכולם, כתיבה רק דרך merge_doc
alter table public.docs enable row level security;
grant select on public.docs to anon, authenticated;
drop policy if exists "read docs" on public.docs;
create policy "read docs" on public.docs for select to anon, authenticated using (true);
revoke all on function public.merge_doc(text, text, jsonb) from public;
grant execute on function public.merge_doc(text, text, jsonb) to anon, authenticated;

-- עדכונים בזמן אמת
do $$ begin
  alter publication supabase_realtime add table public.docs;
exception when duplicate_object then null;
end $$;
