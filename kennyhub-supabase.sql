-- KennyHub 2.3 (tài khoản không cần email, có thích, bình luận, hồ sơ, nhóm chat riêng): chạy trong Supabase > SQL Editor.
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
  public.kh_uid(text), public.kh_signup(text, text, text, text), public.kh_login(text, text),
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

-- ===== v2.3: nhóm chat riêng. Chỉ thành viên trong nhóm đọc và gửi được tin; không ai đọc thẳng từ bảng. =====
create table if not exists public.kh_groups (
  id uuid primary key default gen_random_uuid(),
  name text not null check (char_length(name) between 1 and 40),
  owner uuid not null references public.kh_users(id) on delete cascade,
  code text not null unique,
  created_at timestamptz not null default now());

create table if not exists public.kh_group_members (
  group_id uuid not null references public.kh_groups(id) on delete cascade,
  user_id uuid not null references public.kh_users(id) on delete cascade,
  joined_at timestamptz not null default now(),
  primary key (group_id, user_id));
create index if not exists kh_group_members_user on public.kh_group_members (user_id);

create table if not exists public.kh_group_messages (
  id bigint generated always as identity primary key,
  group_id uuid not null references public.kh_groups(id) on delete cascade,
  user_id uuid references public.kh_users(id) on delete set null,
  name text not null check (char_length(name) between 1 and 24),
  body text not null check (char_length(body) between 1 and 500),
  created_at timestamptz not null default now());
create index if not exists kh_group_messages_group on public.kh_group_messages (group_id, id);

alter table public.kh_groups enable row level security;
alter table public.kh_group_members enable row level security;
alter table public.kh_group_messages enable row level security;
revoke all on public.kh_groups, public.kh_group_members, public.kh_group_messages from public, anon, authenticated;

-- Hai hàm phụ, chỉ các hàm khác gọi được (người ngoài không gọi thẳng được).
create or replace function public.kh_group_code() returns text
language sql volatile security definer set search_path = public, extensions as $$
  select string_agg(substr('ABCDEFGHJKLMNPQRSTUVWXYZ23456789', (get_byte(x.b, i) % 32) + 1, 1), '')
  from (select gen_random_bytes(10) as b) x, generate_series(0, 9) as i
$$;

-- Thông tin một nhóm, nhìn từ phía thành viên p_uid. Mã mời chỉ trưởng nhóm thấy.
create or replace function public.kh_group_json(p_group uuid, p_uid uuid) returns jsonb
language sql stable security definer set search_path = public, extensions as $$
  select jsonb_build_object('id', g.id, 'name', g.name, 'owner', g.owner, 'mine', g.owner = p_uid,
    'code', case when g.owner = p_uid then g.code else null end,
    'members', (select count(*) from public.kh_group_members m where m.group_id = g.id)::int,
    'last', coalesce((select max(x.id) from public.kh_group_messages x where x.group_id = g.id), 0),
    'created_at', g.created_at)
  from public.kh_groups g where g.id = p_group
$$;
revoke execute on function public.kh_group_code(), public.kh_group_json(uuid, uuid), public.kh_user_json(uuid) from public, anon, authenticated;

create or replace function public.kh_group_create(p_token text, p_name text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare v_uid uuid := public.kh_uid(p_token); v_name text := left(trim(regexp_replace(coalesce(p_name, ''), '\s+', ' ', 'g')), 40); v_code text; v_id uuid;
begin
  if v_uid is null then return jsonb_build_object('error', 'login'); end if;
  if v_name = '' then return jsonb_build_object('error', 'bad_data'); end if;
  if (select count(*) from public.kh_groups where owner = v_uid) >= 10
    or (select count(*) from public.kh_group_members where user_id = v_uid) >= 30 then return jsonb_build_object('error', 'too_many'); end if;
  loop v_code := public.kh_group_code(); exit when not exists (select 1 from public.kh_groups where code = v_code); end loop;
  insert into public.kh_groups (name, owner, code) values (v_name, v_uid, v_code) returning id into v_id;
  insert into public.kh_group_members (group_id, user_id) values (v_id, v_uid);
  return jsonb_build_object('group', public.kh_group_json(v_id, v_uid));
end $$;

create or replace function public.kh_my_groups(p_token text) returns jsonb
language plpgsql stable security definer set search_path = public, extensions as $$
declare v_uid uuid := public.kh_uid(p_token);
begin
  if v_uid is null then return jsonb_build_object('error', 'login'); end if;
  return jsonb_build_object('groups', coalesce((select jsonb_agg(public.kh_group_json(m.group_id, v_uid) order by m.joined_at)
    from public.kh_group_members m where m.user_id = v_uid), '[]'::jsonb));
end $$;

-- Xem tên nhóm trước khi vào (cần có mã mời).
create or replace function public.kh_group_peek(p_token text, p_code text) returns jsonb
language plpgsql stable security definer set search_path = public, extensions as $$
declare v_uid uuid := public.kh_uid(p_token); v_g public.kh_groups;
begin
  if v_uid is null then return jsonb_build_object('error', 'login'); end if;
  select * into v_g from public.kh_groups where code = upper(trim(coalesce(p_code, '')));
  if v_g.id is null then return jsonb_build_object('error', 'bad_code'); end if;
  return jsonb_build_object('id', v_g.id, 'name', v_g.name,
    'members', (select count(*) from public.kh_group_members where group_id = v_g.id)::int,
    'joined', exists (select 1 from public.kh_group_members where group_id = v_g.id and user_id = v_uid));
end $$;

create or replace function public.kh_group_join(p_token text, p_code text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare v_uid uuid := public.kh_uid(p_token); v_id uuid;
begin
  if v_uid is null then return jsonb_build_object('error', 'login'); end if;
  select id into v_id from public.kh_groups where code = upper(trim(coalesce(p_code, '')));
  if v_id is null then return jsonb_build_object('error', 'bad_code'); end if;
  if not exists (select 1 from public.kh_group_members where group_id = v_id and user_id = v_uid) then
    if (select count(*) from public.kh_group_members where group_id = v_id) >= 50 then return jsonb_build_object('error', 'group_full'); end if;
    if (select count(*) from public.kh_group_members where user_id = v_uid) >= 30 then return jsonb_build_object('error', 'too_many'); end if;
    insert into public.kh_group_members (group_id, user_id) values (v_id, v_uid) on conflict do nothing;
  end if;
  return jsonb_build_object('group', public.kh_group_json(v_id, v_uid));
end $$;

create or replace function public.kh_group_info(p_token text, p_group uuid) returns jsonb
language plpgsql stable security definer set search_path = public, extensions as $$
declare v_uid uuid := public.kh_uid(p_token);
begin
  if v_uid is null then return jsonb_build_object('error', 'login'); end if;
  if not exists (select 1 from public.kh_group_members where group_id = p_group and user_id = v_uid) then return jsonb_build_object('error', 'forbidden'); end if;
  return jsonb_build_object('group', public.kh_group_json(p_group, v_uid),
    'members', (select jsonb_agg(jsonb_build_object('id', u.id, 'name', u.name, 'role', u.role, 'is_admin', u.is_admin, 'avatar', u.avatar, 'owner', u.id = g.owner) order by m.joined_at)
      from public.kh_group_members m join public.kh_users u on u.id = m.user_id join public.kh_groups g on g.id = m.group_id where m.group_id = p_group));
end $$;

-- Trưởng nhóm: đổi tên (p_name) và/hoặc đổi mã mời mới (p_new_code = true; mã cũ hết dùng được).
create or replace function public.kh_group_update(p_token text, p_group uuid, p_name text, p_new_code boolean) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare v_uid uuid := public.kh_uid(p_token); v_name text := left(trim(regexp_replace(coalesce(p_name, ''), '\s+', ' ', 'g')), 40); v_code text;
begin
  if v_uid is null then return jsonb_build_object('error', 'login'); end if;
  if not exists (select 1 from public.kh_groups where id = p_group and owner = v_uid) then return jsonb_build_object('error', 'forbidden'); end if;
  if p_name is not null then
    if v_name = '' then return jsonb_build_object('error', 'bad_data'); end if;
    update public.kh_groups set name = v_name where id = p_group;
  end if;
  if coalesce(p_new_code, false) then
    loop v_code := public.kh_group_code(); exit when not exists (select 1 from public.kh_groups where code = v_code); end loop;
    update public.kh_groups set code = v_code where id = p_group;
  end if;
  return jsonb_build_object('group', public.kh_group_json(p_group, v_uid));
end $$;

-- Rời nhóm (p_user trống hoặc là chính mình), hoặc trưởng nhóm mời một thành viên ra khỏi nhóm.
create or replace function public.kh_group_remove(p_token text, p_group uuid, p_user uuid) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare v_uid uuid := public.kh_uid(p_token); v_owner uuid; v_who uuid;
begin
  if v_uid is null then return jsonb_build_object('error', 'login'); end if;
  select owner into v_owner from public.kh_groups where id = p_group;
  if v_owner is null then return jsonb_build_object('error', 'not_found'); end if;
  v_who := coalesce(p_user, v_uid);
  if v_who = v_owner then return jsonb_build_object('error', 'owner_stays'); end if;
  if v_who <> v_uid and v_owner <> v_uid then return jsonb_build_object('error', 'forbidden'); end if;
  delete from public.kh_group_members where group_id = p_group and user_id = v_who;
  return jsonb_build_object('ok', true);
end $$;

-- Xóa nhóm cùng toàn bộ tin nhắn: trưởng nhóm hoặc quản lý trang.
create or replace function public.kh_group_delete(p_token text, p_group uuid) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare v_uid uuid := public.kh_uid(p_token);
begin
  if v_uid is null then return jsonb_build_object('error', 'login'); end if;
  if not exists (select 1 from public.kh_groups where id = p_group) then return jsonb_build_object('error', 'not_found'); end if;
  if not exists (select 1 from public.kh_groups where id = p_group and owner = v_uid)
    and not exists (select 1 from public.kh_users where id = v_uid and is_admin) then return jsonb_build_object('error', 'forbidden'); end if;
  delete from public.kh_groups where id = p_group;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.kh_group_send(p_token text, p_group uuid, p_body text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare v_uid uuid := public.kh_uid(p_token); v_name text; v_body text := trim(coalesce(p_body, '')); v_row public.kh_group_messages;
begin
  if v_uid is null then return jsonb_build_object('error', 'login'); end if;
  if not exists (select 1 from public.kh_group_members where group_id = p_group and user_id = v_uid) then return jsonb_build_object('error', 'forbidden'); end if;
  if v_body = '' or char_length(v_body) > 500 then return jsonb_build_object('error', 'bad_data'); end if;
  if (select count(*) from public.kh_group_messages where group_id = p_group and user_id = v_uid and created_at > now() - interval '10 seconds') >= 8 then
    return jsonb_build_object('error', 'slow_chat');
  end if;
  select name into v_name from public.kh_users where id = v_uid;
  insert into public.kh_group_messages (group_id, user_id, name, body) values (p_group, v_uid, v_name, v_body) returning * into v_row;
  -- mỗi nhóm giữ 500 tin gần nhất
  delete from public.kh_group_messages where group_id = p_group
    and id < (select id from public.kh_group_messages where group_id = p_group order by id desc offset 499 limit 1);
  return jsonb_build_object('message', to_jsonb(v_row));
end $$;

-- Đọc tin: p_after = 0 lấy 100 tin gần nhất; p_after > 0 lấy các tin mới hơn tin đó.
create or replace function public.kh_group_messages(p_token text, p_group uuid, p_after bigint) returns jsonb
language plpgsql stable security definer set search_path = public, extensions as $$
declare v_uid uuid := public.kh_uid(p_token);
begin
  if v_uid is null then return jsonb_build_object('error', 'login'); end if;
  if not exists (select 1 from public.kh_group_members where group_id = p_group and user_id = v_uid) then return jsonb_build_object('error', 'forbidden'); end if;
  if coalesce(p_after, 0) <= 0 then
    return jsonb_build_object('messages', coalesce((select jsonb_agg(to_jsonb(t) order by t.id)
      from (select * from public.kh_group_messages where group_id = p_group order by id desc limit 100) t), '[]'::jsonb));
  end if;
  return jsonb_build_object('messages', coalesce((select jsonb_agg(to_jsonb(t) order by t.id)
    from (select * from public.kh_group_messages where group_id = p_group and id > p_after order by id limit 100) t), '[]'::jsonb));
end $$;

-- Xóa một tin trong nhóm: người gửi tin đó hoặc trưởng nhóm.
create or replace function public.kh_group_delete_message(p_token text, p_id bigint) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare v_uid uuid := public.kh_uid(p_token); v_m public.kh_group_messages;
begin
  if v_uid is null then return jsonb_build_object('error', 'login'); end if;
  select * into v_m from public.kh_group_messages where id = p_id;
  if v_m.id is null then return jsonb_build_object('ok', true); end if;
  if not exists (select 1 from public.kh_group_members where group_id = v_m.group_id and user_id = v_uid) then return jsonb_build_object('error', 'forbidden'); end if;
  if v_m.user_id is distinct from v_uid and not exists (select 1 from public.kh_groups where id = v_m.group_id and owner = v_uid) then
    return jsonb_build_object('error', 'forbidden');
  end if;
  delete from public.kh_group_messages where id = p_id;
  return jsonb_build_object('ok', true);
end $$;

-- Quản lý trang: xem danh sách nhóm (tên, trưởng nhóm, số thành viên) để xóa nhóm vi phạm. KHÔNG đọc được tin nhắn.
create or replace function public.kh_groups_admin(p_token text) returns jsonb
language plpgsql stable security definer set search_path = public, extensions as $$
declare v_uid uuid := public.kh_uid(p_token);
begin
  if v_uid is null then return jsonb_build_object('error', 'login'); end if;
  if not exists (select 1 from public.kh_users where id = v_uid and is_admin) then return jsonb_build_object('error', 'forbidden'); end if;
  return jsonb_build_object('groups', coalesce((select jsonb_agg(jsonb_build_object('id', g.id, 'name', g.name, 'owner_name', u.name,
      'members', (select count(*) from public.kh_group_members m where m.group_id = g.id)::int, 'created_at', g.created_at) order by g.created_at desc)
    from public.kh_groups g join public.kh_users u on u.id = g.owner), '[]'::jsonb));
end $$;

grant execute on function
  public.kh_group_create(text, text), public.kh_my_groups(text), public.kh_group_peek(text, text), public.kh_group_join(text, text),
  public.kh_group_info(text, uuid), public.kh_group_update(text, uuid, text, boolean), public.kh_group_remove(text, uuid, uuid),
  public.kh_group_delete(text, uuid), public.kh_group_send(text, uuid, text), public.kh_group_messages(text, uuid, bigint),
  public.kh_group_delete_message(text, bigint), public.kh_groups_admin(text)
  to anon, authenticated;


do $$ begin alter publication supabase_realtime add table public.kh_messages;
exception when others then null; end $$;
notify pgrst, 'reload schema';
