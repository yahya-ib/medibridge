
create schema if not exists cliniva_private;
revoke all on schema cliniva_private from public, anon;
grant usage on schema cliniva_private to authenticated;
alter table public.organization_members drop constraint organization_members_role_check;
alter table public.organization_members add constraint organization_members_role_check check(role in ('owner','admin','staff','viewer'));
create table cliniva_private.staff_invitations (
 id uuid primary key default gen_random_uuid(),
 organization_id uuid not null references public.organizations(id) on delete cascade,
 email text not null check (length(email) between 3 and 254 and email=lower(btrim(email))),
 role text not null check (role in ('admin','staff','viewer')),
 invited_by uuid references auth.users(id) on delete set null,
 created_at timestamptz not null default now(),
 expires_at timestamptz not null default (now()+interval '7 days'),
 state text not null default 'pending' check(state in ('pending','accepted','revoked','expired')),
 accepted_by uuid references auth.users(id) on delete set null,
 last_email_attempt timestamptz,
 email_attempts integer not null default 0
);
alter table cliniva_private.staff_invitations enable row level security;
revoke all on cliniva_private.staff_invitations from public, anon, authenticated;
create unique index staff_invitation_pending_org_email on cliniva_private.staff_invitations(organization_id,email) where state='pending';
create index staff_invitation_email on cliniva_private.staff_invitations(email) where state='pending';

create function cliniva_private.team_command(p_action text, p_org uuid default null, p_invite uuid default null, p_email text default null, p_role text default null, p_user uuid default null) returns jsonb
language plpgsql security definer set search_path='' as $$
declare
 actor uuid := auth.uid(); actor_email text; actor_role text; target_role text; source_role text;
 inv cliniva_private.staff_invitations%rowtype; result jsonb; clean_email text; org_id uuid;
begin
 select lower(u.email) into actor_email from auth.users u where u.id=actor and u.email_confirmed_at is not null and not u.is_anonymous and (u.banned_until is null or u.banned_until<=now());
 if actor is null or actor_email is null then raise exception 'Confirmed account required' using errcode='42501'; end if;
 if p_action='mine' then
   return coalesce((select jsonb_agg(jsonb_build_object('id',i.id,'organization_name',o.name,'role',i.role,'expires_at',i.expires_at) order by i.created_at) from cliniva_private.staff_invitations i join public.organizations o on o.id=i.organization_id join public.organization_members m on m.organization_id=i.organization_id and m.user_id=i.invited_by where i.email=actor_email and i.state='pending' and i.expires_at>now() and (m.role='owner' or (m.role='admin' and i.role in ('staff','viewer')))), '[]'::jsonb);
 end if;
 if p_action='accept' then
   select organization_id into org_id from cliniva_private.staff_invitations where id=p_invite and email=actor_email;
   if org_id is null then raise exception 'Invitation unavailable'; end if;
   perform 1 from public.organizations where id=org_id for update;
   select * into inv from cliniva_private.staff_invitations where id=p_invite and email=actor_email for update;
   if not found or inv.state<>'pending' or inv.expires_at<=now() then raise exception 'Invitation unavailable'; end if;
   select role into source_role from public.organization_members where organization_id=org_id and user_id=inv.invited_by;
   if not coalesce(source_role='owner' or (source_role='admin' and inv.role in ('staff','viewer')),false) then raise exception 'Invitation unavailable'; end if;
   insert into public.organization_members(organization_id,user_id,role) values(org_id,actor,inv.role) on conflict do nothing;
   update cliniva_private.staff_invitations set state='accepted',accepted_by=actor where id=p_invite;
   return jsonb_build_object('organization_id',org_id);
 end if;
 if p_org is null then raise exception 'Organisation required'; end if;
 perform 1 from public.organizations where id=p_org for update;
 select role into actor_role from public.organization_members where organization_id=p_org and user_id=actor;
 if not coalesce(actor_role in ('owner','admin'),false) then raise exception 'Not authorised' using errcode='42501'; end if;
 if p_action='list' then
   return jsonb_build_object(
    'members',coalesce((select jsonb_agg(jsonb_build_object('user_id',m.user_id,'email',u.email,'role',m.role) order by case m.role when 'owner' then 0 when 'admin' then 1 when 'staff' then 2 else 3 end, m.created_at) from public.organization_members m join auth.users u on u.id=m.user_id where m.organization_id=p_org),'[]'::jsonb),
    'invitations',coalesce((select jsonb_agg(jsonb_build_object('id',i.id,'email',i.email,'role',i.role,'expires_at',i.expires_at,'email_attempts',i.email_attempts) order by i.created_at desc) from cliniva_private.staff_invitations i where i.organization_id=p_org and i.state='pending' and i.expires_at>now() and (actor_role='owner' or i.role in ('staff','viewer'))),'[]'::jsonb));
 elsif p_action='create' then
   clean_email := lower(btrim(p_email));
   if p_role is null or p_role not in ('admin','staff','viewer') or (actor_role='admin' and p_role='admin') or clean_email is null or length(clean_email)>254 or clean_email !~ '^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$' then raise exception 'Invalid invitation'; end if;
   if exists(select 1 from public.organization_members m join auth.users u on u.id=m.user_id where m.organization_id=p_org and lower(u.email)=clean_email) then raise exception 'Already a team member'; end if;
   update cliniva_private.staff_invitations set state='expired' where organization_id=p_org and state='pending' and expires_at<=now();
   if exists(select 1 from cliniva_private.staff_invitations where organization_id=p_org and email=clean_email and state='pending') then raise exception 'Invitation already pending'; end if;
   if (select count(*) from cliniva_private.staff_invitations where organization_id=p_org and state='pending')>=30 or (select count(*) from cliniva_private.staff_invitations where invited_by=actor and created_at>now()-interval '1 hour')>=10 then raise exception 'Invitation limit reached'; end if;
   insert into cliniva_private.staff_invitations(organization_id,email,role,invited_by) values(p_org,clean_email,p_role,actor) returning * into inv;
   return jsonb_build_object('id',inv.id);
 elsif p_action in ('revoke','email_target') then
   select * into inv from cliniva_private.staff_invitations where id=p_invite and organization_id=p_org for update;
   if not found or inv.state<>'pending' or inv.expires_at<=now() or (actor_role='admin' and inv.role='admin') then raise exception 'Invitation unavailable'; end if;
   if p_action='revoke' then update cliniva_private.staff_invitations set state='revoked' where id=inv.id; return '{}'::jsonb; end if;
   select role into source_role from public.organization_members where organization_id=p_org and user_id=inv.invited_by;
   if not coalesce(source_role='owner' or (source_role='admin' and inv.role in ('staff','viewer')),false) then raise exception 'Invitation unavailable'; end if;
   if inv.email_attempts>=3 or inv.last_email_attempt>now()-interval '10 minutes' then raise exception 'Email attempt limit reached'; end if;
   update cliniva_private.staff_invitations set email_attempts=email_attempts+1,last_email_attempt=now() where id=inv.id;
   return jsonb_build_object('email',inv.email);
 elsif p_action in ('change','remove') then
   select role into target_role from public.organization_members where organization_id=p_org and user_id=p_user;
   if p_user is null or p_user=actor or target_role is null or target_role='owner' or (actor_role='admin' and target_role='admin') then raise exception 'Cannot modify this member'; end if;
   if p_action='change' then
     if p_role is null or p_role not in ('admin','staff','viewer') or (actor_role='admin' and p_role='admin') then raise exception 'Invalid role'; end if;
     update public.organization_members set role=p_role where organization_id=p_org and user_id=p_user;
   else
     delete from public.organization_members where organization_id=p_org and user_id=p_user;
   end if;
   update cliniva_private.staff_invitations set state='revoked' where organization_id=p_org and invited_by=p_user and state='pending' and (p_action='remove' or p_role not in ('owner','admin'));
   return '{}'::jsonb;
 else raise exception 'Invalid action';
 end if;
end $$;
revoke all on function cliniva_private.team_command(text,uuid,uuid,text,text,uuid) from public,anon,authenticated;
grant execute on function cliniva_private.team_command(text,uuid,uuid,text,text,uuid) to authenticated;
create function public.cliniva_team(p_action text,p_org uuid default null,p_invite uuid default null,p_email text default null,p_role text default null,p_user uuid default null) returns jsonb language sql security invoker set search_path='' as $$ select cliniva_private.team_command(p_action,p_org,p_invite,p_email,p_role,p_user) $$;
revoke all on function public.cliniva_team(text,uuid,uuid,text,text,uuid) from public,anon,authenticated;
grant execute on function public.cliniva_team(text,uuid,uuid,text,text,uuid) to authenticated;

-- Retain compatibility for previous dashboard while moving privileged implementations out of exposed schema.
alter function public.list_organization_team(uuid) set schema cliniva_private;
alter function public.manage_organization_member(uuid,text,text,uuid,text) set schema cliniva_private;
revoke all on function cliniva_private.list_organization_team(uuid),cliniva_private.manage_organization_member(uuid,text,text,uuid,text) from public,anon,authenticated;
grant execute on function cliniva_private.list_organization_team(uuid),cliniva_private.manage_organization_member(uuid,text,text,uuid,text) to authenticated;
create function public.list_organization_team(p_org uuid) returns table(user_id uuid,email text,role text) language sql security invoker set search_path='' as $$ select * from cliniva_private.list_organization_team(p_org) $$;
create function public.manage_organization_member(p_org uuid,p_action text,p_email text default null,p_user uuid default null,p_role text default null) returns void language sql security invoker set search_path='' as $$ select cliniva_private.manage_organization_member(p_org,p_action,p_email,p_user,p_role) $$;
revoke all on function public.list_organization_team(uuid),public.manage_organization_member(uuid,text,text,uuid,text) from public,anon,authenticated;
grant execute on function public.list_organization_team(uuid),public.manage_organization_member(uuid,text,text,uuid,text) to authenticated;
revoke execute on function public.rls_auto_enable() from public,anon,authenticated;

-- Staff may register and record synthetic clinical activity, but not manage outreach or staff.
create policy "Staff register demo patients" on public.patient_registry_demo for insert to authenticated with check(exists(select 1 from public.organization_members m where m.organization_id=patient_registry_demo.organization_id and m.user_id=(select auth.uid()) and m.role='staff'));
create policy "Staff insert demo screenings" on public.screenings_demo for insert to authenticated with check(exists(select 1 from public.organization_members m join public.patient_registry_demo p on p.organization_id=m.organization_id where m.organization_id=screenings_demo.organization_id and m.user_id=(select auth.uid()) and m.role='staff' and p.id=screenings_demo.patient_id));
create policy "Staff insert demo referrals" on public.referrals_demo for insert to authenticated with check(exists(select 1 from public.organization_members m join public.patient_registry_demo p on p.organization_id=m.organization_id where m.organization_id=referrals_demo.organization_id and m.user_id=(select auth.uid()) and m.role='staff' and p.id=referrals_demo.patient_id));
create policy "Staff update demo referral status" on public.referrals_demo for update to authenticated using(exists(select 1 from public.organization_members m where m.organization_id=referrals_demo.organization_id and m.user_id=(select auth.uid()) and m.role='staff')) with check(exists(select 1 from public.organization_members m where m.organization_id=referrals_demo.organization_id and m.user_id=(select auth.uid()) and m.role='staff'));
revoke truncate, trigger, references on public.outreaches from public,anon,authenticated;
revoke update on public.outreaches from public,anon,authenticated;
grant update(title,location,outreach_date,description) on public.outreaches to authenticated;
revoke update on public.referrals_demo from public,anon,authenticated;
grant update(status) on public.referrals_demo to authenticated;
