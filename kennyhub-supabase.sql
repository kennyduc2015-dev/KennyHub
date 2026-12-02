-- KennyHub 2.0 (tài khoản không cần email, có thích, bình luận, hồ sơ): chạy trong Supabase > SQL Editor.
-- Chạy lại nhiều lần cũng không sao. Không cần sửa gì trong đoạn mã này.
-- Tài khoản ĐĂNG KÝ ĐẦU TIÊN trên trang KennyHub sẽ là quản lý.
-- (Đặt quản lý bằng tay: update public.kh_users set is_admin = true where username = 'ten_dang_nhap';)

create extension if not exists pgcrypto with schema extensions;

-- ===== Bảng =====
create table if not exists public.kh_users (
  id uuid primary key default gen_random_uuid(),
  username text not null unique check (username ~ '^[a-z0-9_.]{3,20}$'),
  name text not null check (char_length(name) between 1 and 24),
  role text not null default 'user' check (role in ('user','dev')),
  is_admin boolean not null default false,
  pass_hash text not null,
  fails int not null default 0,
  locked_until timestamptz,
  created_at timestamptz not null default now());

create table if not exists public.kh_sessions (
  token_hash text primary key,
  user_id uuid not null references public.kh_users(id) on delete cascade,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default (now() + interval '60 days'));

create table if not exists public.kh_items (
  id uuid primary key default gen_random_uuid(),
  type text not null check (type in ('video','game','post','faq')),
  data jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now());
alter table public.kh_items add column if not exists owner uuid;
alter table public.kh_items alter column owner drop default;

create table if not exists public.kh_messages (
  id bigint generated always as identity primary key,
  room text not null check (char_length(room) <= 40),
  name text not null check (char_length(name) between 1 and 24),
  body text not null check (char_length(body) between 1 and 500),
  created_at timestamptz not null default now());
alter table public.kh_messages add column if not exists user_id uuid;
alter table public.kh_messages alter column user_id drop default;

-- v2.0: ảnh đại diện, thích, bình luận
alter table public.kh_users add column if not exists avatar text;

create table if not exists public.kh_likes (
  item_id uuid not null references public.kh_items(id) on delete cascade,
  user_id uuid not null references public.kh_users(id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (item_id, user_id));

create table if not exists public.kh_comments (
  id bigint generated always as identity primary key,
  item_id uuid not null references public.kh_items(id) on delete cascade,
  user_id uuid references public.kh_users(id) on delete set null,
  name text not null check (char_length(name) between 1 and 24),
  body text not null check (char_length(body) between 1 and 500),
  created_at timestamptz not null default now());
create index if not exists kh_comments_item on public.kh_comments (item_id, created_at);

-- ===== Dọn bản cài đặt cũ (nếu có) =====
drop policy if exists kh_items_read on public.kh_items;
drop policy if exists kh_items_admin on public.kh_items;
drop policy if exists kh_items_add on public.kh_items;
drop policy if exists kh_items_edit on public.kh_items;
drop policy if exists kh_items_del on public.kh_items;
drop policy if exists kh_msg_read on public.kh_messages;
drop policy if exists kh_msg_send on public.kh_messages;
drop policy if exists kh_msg_admin on public.kh_messages;
drop policy if exists kh_cmt_read on public.kh_comments;
drop table if exists public.kh_profiles;
drop table if exists public.kh_admins;
drop function if exists public.kh_is_admin();
drop function if exists public.kh_is_dev();

-- ===== Quyền: ai cũng ĐỌC được nội dung và tin nhắn; mọi thao tác GHI đều đi qua các hàm bên dưới =====
alter table public.kh_users enable row level security;
alter table public.kh_sessions enable row level security;
alter table public.kh_items enable row level security;
alter table public.kh_messages enable row level security;
alter table public.kh_likes enable row level security;
alter table public.kh_comments enable row level security;
revoke all on public.kh_users, public.kh_sessions, public.kh_likes from anon, authenticated;
revoke insert, update, delete on public.kh_items, public.kh_messages, public.kh_comments from anon, authenticated;
grant select on public.kh_items, public.kh_messages, public.kh_comments to anon, authenticated;
create policy kh_items_read on public.kh_items for select using (true);
create policy kh_msg_read on public.kh_messages for select using (true);
create policy kh_cmt_read on public.kh_comments for select using (true);

-- Thông tin công khai của thành viên (KHÔNG có tên đăng nhập, KHÔNG có mật khẩu) và số lượt thích, bình luận
create or replace view public.kh_people as
  select id, name, role, is_admin, avatar from public.kh_users;
create or replace view public.kh_item_stats as
  select i.id as item_id,
    (select count(*) from public.kh_likes l where l.item_id = i.id)::int as likes,
    (select count(*) from public.kh_comments c where c.item_id = i.id)::int as comments
  from public.kh_items i;
grant select on public.kh_people, public.kh_item_stats to anon, authenticated;

-- ===== Hàm =====
create or replace function public.kh_uid(p_token text) returns uuid
language sql stable security definer set search_path = public, extensions as $$
  select s.user_id from public.kh_sessions s
  where coalesce(p_token, '') <> ''
    and s.token_hash = encode(sha256(convert_to(p_token, 'UTF8')), 'hex')
    and s.expires_at > now()
$$;

create or replace function public.kh_user_json(p_id uuid) returns jsonb
language sql stable security definer set search_path = public, extensions as $$
  select jsonb_build_object('id', u.id, 'username', u.username, 'name', u.name, 'role', u.role, 'is_admin', u.is_admin, 'avatar', u.avatar)
  from public.kh_users u where u.id = p_id
$$;

create or replace function public.kh_signup(p_username text, p_password text, p_name text, p_role text default 'user') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare
  v_un text := lower(trim(coalesce(p_username, '')));
  v_name text := left(trim(regexp_replace(coalesce(p_name, ''), '\s+', ' ', 'g')), 24);
  v_id uuid; v_tok text; v_first boolean;
begin
  if v_un !~ '^[a-z0-9_.]{3,20}$' then return jsonb_build_object('error', 'bad_username'); end if;
  if char_length(coalesce(p_password, '')) < 6 or char_length(p_password) > 72 then return jsonb_build_object('error', 'bad_password'); end if;
  if v_name = '' then v_name := v_un; end if;
  lock table public.kh_users in share row exclusive mode;
  if exists (select 1 from public.kh_users where username = v_un) then return jsonb_build_object('error', 'username_taken'); end if;
  v_first := not exists (select 1 from public.kh_users where is_admin);
  insert into public.kh_users (username, name, role, is_admin, pass_hash)
    values (v_un, v_name, case when p_role = 'dev' then 'dev' else 'user' end, v_first, crypt(p_password, gen_salt('bf', 10)))
    returning id into v_id;
  v_tok := replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', '');
  insert into public.kh_sessions (token_hash, user_id) values (encode(sha256(convert_to(v_tok, 'UTF8')), 'hex'), v_id);
  return jsonb_build_object('token', v_tok, 'user', public.kh_user_json(v_id));
end $$;

create or replace function public.kh_login(p_username text, p_password text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare v public.kh_users; v_tok text;
begin
  select * into v from public.kh_users where username = lower(trim(coalesce(p_username, '')));
  if not found then
    perform crypt(coalesce(p_password, ''), gen_salt('bf', 10));
    return jsonb_build_object('error', 'bad_login');
  end if;
  if v.locked_until is not null and v.locked_until > now() then return jsonb_build_object('error', 'locked'); end if;
  if v.pass_hash <> crypt(coalesce(p_password, ''), v.pass_hash) then
    if v.fails + 1 >= 5 then
      update public.kh_users set fails = 0, locked_until = now() + interval '1 minute' where id = v.id;
    else
      update public.kh_users set fails = v.fails + 1 where id = v.id;
    end if;
    return jsonb_build_object('error', 'bad_login');
  end if;
  update public.kh_users set fails = 0, locked_until = null where id = v.id;
  delete from public.kh_sessions where expires_at < now();
  v_tok := replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', '');
  insert into public.kh_sessions (token_hash, user_id) values (encode(sha256(convert_to(v_tok, 'UTF8')), 'hex'), v.id);
  return jsonb_build_object('token', v_tok, 'user', public.kh_user_json(v.id));
end $$;

create or replace function public.kh_me(p_token text) returns jsonb
language sql stable security definer set search_path = public, extensions as $$
  select jsonb_build_object('user', public.kh_user_json(public.kh_uid(p_token)))
$$;

create or replace function public.kh_logout(p_token text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
begin
  delete from public.kh_sessions where token_hash = encode(sha256(convert_to(coalesce(p_token, ''), 'UTF8')), 'hex');
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.kh_become_dev(p_token text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare v_uid uuid := public.kh_uid(p_token);
begin
  if v_uid is null then return jsonb_build_object('error', 'login'); end if;
  update public.kh_users set role = 'dev' where id = v_uid;
  return jsonb_build_object('user', public.kh_user_json(v_uid));
end $$;

-- Thêm (p_id để trống) hoặc sửa nội dung. Quản lý làm được mọi thứ; creator chỉ đăng và sửa video, game của chính mình.
create or replace function public.kh_save_item(p_token text, p_id uuid, p_type text, p_data jsonb) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare v_uid uuid := public.kh_uid(p_token); v_u public.kh_users; v_row public.kh_items; v_data jsonb;
begin
  if v_uid is null then return jsonb_build_object('error', 'login'); end if;
  select * into v_u from public.kh_users where id = v_uid;
  if p_data is null or jsonb_typeof(p_data) <> 'object' or trim(coalesce(p_data ->> 'name', '')) = '' then return jsonb_build_object('error', 'bad_data'); end if;
  if octet_length(p_data::text) > 600000 then return jsonb_build_object('error', 'too_big'); end if;
  v_data := case when v_u.is_admin then p_data else p_data || jsonb_build_object('by', v_u.name) end;
  if p_id is null then
    if p_type is null or p_type not in ('video','game','post','faq') then return jsonb_build_object('error', 'bad_data'); end if;
    if not (v_u.is_admin or (v_u.role = 'dev' and p_type in ('video','game'))) then return jsonb_build_object('error', 'forbidden'); end if;
    insert into public.kh_items (type, data, owner) values (p_type, v_data, v_uid) returning * into v_row;
  else
    select * into v_row from public.kh_items where id = p_id;
    if not found then return jsonb_build_object('error', 'not_found'); end if;
    if not (v_u.is_admin or (v_u.role = 'dev' and v_row.owner = v_uid and v_row.type in ('video','game'))) then return jsonb_build_object('error', 'forbidden'); end if;
    update public.kh_items set data = v_data where id = p_id returning * into v_row;
  end if;
  return jsonb_build_object('item', to_jsonb(v_row));
end $$;

create or replace function public.kh_delete_item(p_token text, p_id uuid) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare v_uid uuid := public.kh_uid(p_token); v_u public.kh_users; v_row public.kh_items;
begin
  if v_uid is null then return jsonb_build_object('error', 'login'); end if;
  select * into v_u from public.kh_users where id = v_uid;
  select * into v_row from public.kh_items where id = p_id;
  if not found then return jsonb_build_object('ok', true); end if;
  if not (v_u.is_admin or (v_u.role = 'dev' and v_row.owner = v_uid and v_row.type in ('video','game'))) then return jsonb_build_object('error', 'forbidden'); end if;
  delete from public.kh_items where id = p_id;
  return jsonb_build_object('ok', true);
end $$;

-- Gửi tin nhắn: khách dùng tên tự gõ; thành viên luôn dùng tên tài khoản và được gắn dấu thành viên.
create or replace function public.kh_send(p_token text, p_room text, p_name text, p_body text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare v_uid uuid := public.kh_uid(p_token); v_name text; v_body text := trim(coalesce(p_body, '')); v_row public.kh_messages;
begin
  if coalesce(p_token, '') <> '' and v_uid is null then return jsonb_build_object('error', 'login'); end if;
  if v_uid is not null then select name into v_name from public.kh_users where id = v_uid;
  else v_name := left(trim(regexp_replace(coalesce(p_name, ''), '\s+', ' ', 'g')), 24); end if;
  if coalesce(v_name, '') = '' or v_body = '' or char_length(v_body) > 500 or char_length(coalesce(p_room, '')) not between 1 and 40 then
    return jsonb_build_object('error', 'bad_data');
  end if;
  insert into public.kh_messages (room, name, body, user_id) values (p_room, v_name, v_body, v_uid) returning * into v_row;
  return jsonb_build_object('message', to_jsonb(v_row));
end $$;

create or replace function public.kh_delete_message(p_token text, p_id bigint) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare v_uid uuid := public.kh_uid(p_token);
begin
  if v_uid is null then return jsonb_build_object('error', 'login'); end if;
  if not exists (select 1 from public.kh_users where id = v_uid and is_admin) then return jsonb_build_object('error', 'forbidden'); end if;
  delete from public.kh_messages where id = p_id;
  return jsonb_build_object('ok', true);
end $$;

grant execute on function
  public.kh_uid(text), public.kh_user_json(uuid), public.kh_signup(text, text, text, text), public.kh_login(text, text),
  public.kh_me(text), public.kh_logout(text), public.kh_become_dev(text),
  public.kh_save_item(text, uuid, text, jsonb), public.kh_delete_item(text, uuid),
  public.kh_send(text, text, text, text), public.kh_delete_message(text, bigint)
  to anon, authenticated;

-- ===== v2.0: hồ sơ =====
-- p_name / p_avatar để trống (null) nghĩa là giữ nguyên; p_avatar = '' nghĩa là bỏ ảnh.
create or replace function public.kh_update_profile(p_token text, p_name text, p_avatar text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare v_uid uuid := public.kh_uid(p_token); v_name text;
begin
  if v_uid is null then return jsonb_build_object('error', 'login'); end if;
  if p_name is not null then
    v_name := left(trim(regexp_replace(p_name, '\s+', ' ', 'g')), 24);
    if v_name = '' then return jsonb_build_object('error', 'bad_data'); end if;
    update public.kh_users set name = v_name where id = v_uid;
  end if;
  if p_avatar is not null then
    if p_avatar = '' then
      update public.kh_users set avatar = null where id = v_uid;
    elsif char_length(p_avatar) > 60000 or p_avatar !~ '^data:image/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$' then
      return jsonb_build_object('error', 'bad_avatar');
    else
      update public.kh_users set avatar = p_avatar where id = v_uid;
    end if;
  end if;
  return jsonb_build_object('user', public.kh_user_json(v_uid));
end $$;

create or replace function public.kh_change_password(p_token text, p_old text, p_new text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare v_uid uuid := public.kh_uid(p_token); v public.kh_users;
begin
  if v_uid is null then return jsonb_build_object('error', 'login'); end if;
  select * into v from public.kh_users where id = v_uid;
  if v.locked_until is not null and v.locked_until > now() then return jsonb_build_object('error', 'locked'); end if;
  if v.pass_hash <> crypt(coalesce(p_old, ''), v.pass_hash) then
    if v.fails + 1 >= 5 then update public.kh_users set fails = 0, locked_until = now() + interval '1 minute' where id = v_uid;
    else update public.kh_users set fails = v.fails + 1 where id = v_uid; end if;
    return jsonb_build_object('error', 'bad_old_password');
  end if;
  if char_length(coalesce(p_new, '')) < 6 or char_length(p_new) > 72 then return jsonb_build_object('error', 'bad_password'); end if;
  update public.kh_users set pass_hash = crypt(p_new, gen_salt('bf', 10)), fails = 0, locked_until = null where id = v_uid;
  -- đăng xuất mọi máy khác, giữ phiên đang dùng
  delete from public.kh_sessions where user_id = v_uid and token_hash <> encode(sha256(convert_to(p_token, 'UTF8')), 'hex');
  return jsonb_build_object('ok', true);
end $$;

-- ===== v2.0: thích =====
create or replace function public.kh_like(p_token text, p_item uuid) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare v_uid uuid := public.kh_uid(p_token); v_liked boolean;
begin
  if v_uid is null then return jsonb_build_object('error', 'login'); end if;
  if not exists (select 1 from public.kh_items where id = p_item) then return jsonb_build_object('error', 'not_found'); end if;
  delete from public.kh_likes where item_id = p_item and user_id = v_uid;
  if found then v_liked := false;
  else insert into public.kh_likes (item_id, user_id) values (p_item, v_uid) on conflict do nothing; v_liked := true; end if;
  return jsonb_build_object('liked', v_liked, 'likes', (select count(*) from public.kh_likes where item_id = p_item));
end $$;

create or replace function public.kh_my_likes(p_token text) returns jsonb
language sql stable security definer set search_path = public, extensions as $$
  select jsonb_build_object('items', coalesce((select jsonb_agg(l.item_id) from public.kh_likes l where l.user_id = public.kh_uid(p_token)), '[]'::jsonb))
$$;

-- ===== v2.0: bình luận (chỉ thành viên đã đăng nhập) =====
create or replace function public.kh_comment(p_token text, p_item uuid, p_body text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare v_uid uuid := public.kh_uid(p_token); v_body text := trim(coalesce(p_body, '')); v_name text; v_row public.kh_comments;
begin
  if v_uid is null then return jsonb_build_object('error', 'login'); end if;
  if v_body = '' or char_length(v_body) > 500 then return jsonb_build_object('error', 'bad_data'); end if;
  if not exists (select 1 from public.kh_items where id = p_item) then return jsonb_build_object('error', 'not_found'); end if;
  if exists (select 1 from public.kh_comments where user_id = v_uid and created_at > now() - interval '3 seconds') then return jsonb_build_object('error', 'slow'); end if;
  select name into v_name from public.kh_users where id = v_uid;
  insert into public.kh_comments (item_id, user_id, name, body) values (p_item, v_uid, v_name, v_body) returning * into v_row;
  return jsonb_build_object('comment', to_jsonb(v_row));
end $$;

-- Xóa bình luận: người viết, chủ bài đăng, hoặc quản lý.
create or replace function public.kh_delete_comment(p_token text, p_id bigint) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare v_uid uuid := public.kh_uid(p_token); v_c public.kh_comments;
begin
  if v_uid is null then return jsonb_build_object('error', 'login'); end if;
  select * into v_c from public.kh_comments where id = p_id;
  if not found then return jsonb_build_object('ok', true); end if;
  if not (v_c.user_id = v_uid
       or exists (select 1 from public.kh_users where id = v_uid and is_admin)
       or exists (select 1 from public.kh_items where id = v_c.item_id and owner = v_uid)) then
    return jsonb_build_object('error', 'forbidden');
  end if;
  delete from public.kh_comments where id = p_id;
  return jsonb_build_object('ok', true);
end $$;

grant execute on function
  public.kh_update_profile(text, text, text), public.kh_change_password(text, text, text),
  public.kh_like(text, uuid), public.kh_my_likes(text),
  public.kh_comment(text, uuid, text), public.kh_delete_comment(text, bigint)
  to anon, authenticated;

do $$ begin alter publication supabase_realtime add table public.kh_messages;
exception when others then null; end $$;
notify pgrst, 'reload schema';
