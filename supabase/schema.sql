-- VOTEPARTY 3D secure persistence schema. Apply in Supabase SQL editor.
create extension if not exists pgcrypto;
create type public.event_status as enum ('draft','waiting','voting_open','voting_closed','revealing','revealed');
create table public.events (
 id uuid primary key default gen_random_uuid(), event_code text not null unique, slug text unique,
 title text not null, description text default '', category text not null default 'Baby Shower',
 host_id uuid not null references auth.users(id) on delete cascade,
 status public.event_status not null default 'waiting', settings jsonb not null default '{}'::jsonb,
 theme jsonb not null default '{}'::jsonb, winning_option_id uuid, reveal_at timestamptz,
 created_at timestamptz not null default now(), updated_at timestamptz not null default now()
);
create table public.polls (
 id uuid primary key default gen_random_uuid(), event_id uuid not null references public.events(id) on delete cascade,
 question text not null, settings jsonb not null default '{}'::jsonb, created_at timestamptz not null default now()
);
create table public.poll_options (
 id uuid primary key default gen_random_uuid(), poll_id uuid not null references public.polls(id) on delete cascade,
 label text not null, color text not null default '#a48af5', image_url text, animation_type text not null default 'celebration', sort_order int not null default 0,
 unique(poll_id,label), unique(poll_id,id)
);
alter table public.events add constraint events_winning_option_fk foreign key(winning_option_id) references public.poll_options(id);
create table public.participants (
 id uuid primary key default gen_random_uuid(), event_id uuid not null references public.events(id) on delete cascade,
 participant_name text, participant_session_hash text not null, joined_at timestamptz not null default now(),
 unique(event_id,participant_session_hash), unique(event_id,id)
);
create table public.votes (
 id uuid primary key default gen_random_uuid(), event_id uuid not null references public.events(id) on delete cascade,
 poll_id uuid not null references public.polls(id) on delete cascade, option_id uuid not null,
 participant_id uuid not null, created_at timestamptz not null default now(),
 foreign key(poll_id,option_id) references public.poll_options(poll_id,id),
 foreign key(event_id,participant_id) references public.participants(event_id,id),
 unique(poll_id,participant_id)
);
create table public.results (
 event_id uuid primary key references public.events(id) on delete cascade,
 winning_option_id uuid not null references public.poll_options(id), final_counts jsonb not null,
 total_votes int not null, revealed_at timestamptz not null default now()
);
create index events_host_created_idx on public.events(host_id,created_at desc);
create index participants_event_idx on public.participants(event_id);
create index votes_event_poll_idx on public.votes(event_id,poll_id);
alter table public.events enable row level security; alter table public.polls enable row level security;
alter table public.poll_options enable row level security; alter table public.participants enable row level security;
alter table public.votes enable row level security; alter table public.results enable row level security;
create policy "hosts manage own events" on public.events for all to authenticated using(host_id=auth.uid()) with check(host_id=auth.uid());
create policy "published event state readable" on public.events for select to anon,authenticated using(status <> 'draft');
create policy "hosts manage polls" on public.polls for all to authenticated using(exists(select 1 from public.events e where e.id=event_id and e.host_id=auth.uid())) with check(exists(select 1 from public.events e where e.id=event_id and e.host_id=auth.uid()));
create policy "polls readable" on public.polls for select to anon,authenticated using(exists(select 1 from public.events e where e.id=event_id and e.status <> 'draft'));
create policy "hosts manage options" on public.poll_options for all to authenticated using(exists(select 1 from public.polls p join public.events e on e.id=p.event_id where p.id=poll_id and e.host_id=auth.uid())) with check(exists(select 1 from public.polls p join public.events e on e.id=p.event_id where p.id=poll_id and e.host_id=auth.uid()));
create policy "options readable" on public.poll_options for select to anon,authenticated using(exists(select 1 from public.polls p join public.events e on e.id=p.event_id where p.id=poll_id and e.status <> 'draft'));
create policy "participant counts readable" on public.participants for select to anon,authenticated using(true);
create policy "votes host readable" on public.votes for select to authenticated using(exists(select 1 from public.events e where e.id=event_id and e.host_id=auth.uid()));
create policy "results public after reveal" on public.results for select to anon,authenticated using(exists(select 1 from public.events e where e.id=event_id and e.status='revealed'));
-- No direct anonymous writes to participant, vote, or result tables. Only security-definer RPCs write votes/state.
create or replace function public.cast_event_vote(p_event_code text,p_option_label text,p_participant_name text default null)
returns jsonb language plpgsql security definer set search_path=public as $$
declare ev events%rowtype; po poll_options%rowtype; po_poll polls%rowtype; part participants%rowtype; session_token text;
begin
 session_token := current_setting('request.headers',true)::jsonb->>'x-voteparty-session';
 if session_token is null or length(session_token)<32 then raise exception 'Join the event again to create a valid participant session'; end if;
 select * into ev from events where event_code=upper(p_event_code) for update;
 if not found or ev.status<>'voting_open' then raise exception 'Voting is not open'; end if;
 select p.* into po_poll from polls p where p.event_id=ev.id order by p.created_at limit 1;
 select o.* into po from poll_options o where o.poll_id=po_poll.id and lower(o.label)=lower(p_option_label);
 if not found then raise exception 'Invalid poll option'; end if;
 insert into participants(event_id,participant_name,participant_session_hash) values(ev.id,left(p_participant_name,60),encode(digest(session_token,'sha256'),'hex'))
 on conflict(event_id,participant_session_hash) do update set participant_name=coalesce(excluded.participant_name,participants.participant_name) returning * into part;
 insert into votes(event_id,poll_id,option_id,participant_id) values(ev.id,po_poll.id,po.id,part.id);
 return jsonb_build_object('accepted',true);
end $$;
revoke all on function public.cast_event_vote(text,text,text) from public;
grant execute on function public.cast_event_vote(text,text,text) to anon,authenticated;
create or replace function public.host_set_event_status(p_event_code text,p_status text)
returns jsonb language plpgsql security definer set search_path=public as $$
declare ev events%rowtype; pollid uuid; winner uuid; counts jsonb; total int;
begin
 if auth.uid() is null then raise exception 'Sign in as the event host'; end if;
 select * into ev from events where event_code=upper(p_event_code) and host_id=auth.uid() for update;
 if not found then raise exception 'Event not found for this host'; end if;
 if p_status not in ('waiting','voting_open','voting_closed','revealed') then raise exception 'Invalid event status'; end if;
 if p_status='revealed' then
  if ev.status not in ('voting_closed','revealed') then raise exception 'Close voting before revealing'; end if;
  select id into pollid from polls where event_id=ev.id order by created_at limit 1;
  select coalesce(jsonb_object_agg(label,n), '{}'::jsonb),coalesce(sum(n),0)::int into counts,total from (select o.label,count(v.id)::int n from poll_options o left join votes v on v.option_id=o.id where o.poll_id=pollid group by o.id,o.label) q;
  select option_id into winner from votes where poll_id=pollid group by option_id order by count(*) desc, option_id limit 1;
  update events set status='revealed',winning_option_id=winner,reveal_at=now(),updated_at=now() where id=ev.id;
  insert into results(event_id,winning_option_id,final_counts,total_votes) values(ev.id,winner,counts,total) on conflict(event_id) do update set winning_option_id=excluded.winning_option_id,final_counts=excluded.final_counts,total_votes=excluded.total_votes,revealed_at=now();
 else update events set status=p_status::event_status,updated_at=now() where id=ev.id;
 end if;
 return jsonb_build_object('status',p_status);
end $$;
revoke all on function public.host_set_event_status(text,text) from public;
grant execute on function public.host_set_event_status(text,text) to authenticated;
-- Enable Realtime publication for persisted state updates.
alter publication supabase_realtime add table public.events, public.votes, public.participants;
