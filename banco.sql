-- Cadê Meu Outro Eu? - banco de dados (versão só pra maiores de 18, com países)
-- roda tudo de uma vez no SQL Editor do Supabase
-- pode rodar de novo sem medo: não apaga nada, só atualiza

-- ============ TABELAS ============

-- perfil de cada pessoa (o id é o mesmo do login anônimo)
create table if not exists public.perfis (
  id uuid primary key references auth.users(id) on delete cascade,
  apelido text not null check (char_length(apelido) between 2 and 30),
  idade int not null check (idade between 18 and 99),
  pais text not null default 'BR' check (pais ~ '^[A-Z]{2}$'),
  uf text check (char_length(uf) <= 12),          -- código do estado/região
  estado_nome text check (char_length(estado_nome) <= 80),
  cidade text not null check (char_length(cidade) between 2 and 80),
  signo text not null check (signo in ('Áries','Touro','Gêmeos','Câncer','Leão','Virgem','Libra','Escorpião','Sagitário','Capricórnio','Aquário','Peixes')),
  hora text check (hora in ('Manhã','Tarde','Noite','Madrugada')),
  ano int check (ano between 2008 and 2026),
  gostos text[] not null default '{}' check (cardinality(gostos) <= 4),
  artistas text check (char_length(artistas) <= 120),
  busca jsonb,
  -- prova de que a pessoa disse que é maior e aceitou os termos
  maior_declarado boolean not null check (maior_declarado),
  termos_versao text not null check (char_length(termos_versao) <= 20),
  termos_aceitos_em timestamptz not null default now(),
  -- escondido da busca (por denúncia). você olha e decide no Table Editor
  oculto boolean not null default false,
  criado_em timestamptz not null default now()
);

-- atualização (países): se a tabela já existia, ajeita as colunas
alter table public.perfis add column if not exists pais text not null default 'BR';
alter table public.perfis add column if not exists estado_nome text;
alter table public.perfis drop constraint if exists perfis_uf_check;
alter table public.perfis add constraint perfis_uf_check check (char_length(uf) <= 12);
alter table public.perfis drop constraint if exists perfis_pais_check;
alter table public.perfis add constraint perfis_pais_check check (pais ~ '^[A-Z]{2}$');
alter table public.perfis drop constraint if exists perfis_estado_nome_check;
alter table public.perfis add constraint perfis_estado_nome_check check (char_length(estado_nome) <= 80);
alter table public.perfis drop constraint if exists perfis_cidade_check;
alter table public.perfis add constraint perfis_cidade_check check (char_length(cidade) between 2 and 80);
create index if not exists perfis_pais_idx on public.perfis (pais, uf);

-- pedidos de "é você?"
create table if not exists public.pedidos (
  id bigint generated always as identity primary key,
  de uuid not null references public.perfis(id) on delete cascade,
  para uuid not null references public.perfis(id) on delete cascade,
  status text not null default 'pendente' check (status in ('pendente','aceito','recusado')),
  criado_em timestamptz not null default now(),
  unique (de, para),
  check (de <> para)
);
create index if not exists pedidos_para_idx on public.pedidos (para, status);

-- denúncias
create table if not exists public.denuncias (
  id bigint generated always as identity primary key,
  de uuid not null references public.perfis(id) on delete cascade,
  para uuid not null references public.perfis(id) on delete cascade,
  motivo text not null check (motivo in ('menor','falso','assedio','golpe','outro')),
  criado_em timestamptz not null default now(),
  unique (de, para),
  check (de <> para)
);
create index if not exists denuncias_para_idx on public.denuncias (para);

-- chat (só entre quem deu match). fica guardado pra moderação se tiver denúncia
create table if not exists public.mensagens (
  id bigint generated always as identity primary key,
  de uuid not null references public.perfis(id) on delete cascade,
  para uuid not null references public.perfis(id) on delete cascade,
  texto text not null check (char_length(texto) between 1 and 500),
  criado_em timestamptz not null default now(),
  check (de <> para)
);
create index if not exists mensagens_par_idx on public.mensagens (least(de, para), greatest(de, para), id);

-- ============ SEGURANÇA (RLS) ============
alter table public.perfis enable row level security;
alter table public.mensagens enable row level security;
alter table public.pedidos enable row level security;
alter table public.denuncias enable row level security;

-- cada um só mexe no próprio perfil
drop policy if exists "perfil proprio ler" on public.perfis;
drop policy if exists "perfil proprio criar" on public.perfis;
drop policy if exists "perfil proprio editar" on public.perfis;
drop policy if exists "perfil proprio apagar" on public.perfis;
create policy "perfil proprio ler" on public.perfis for select to authenticated using (id = auth.uid());
create policy "perfil proprio criar" on public.perfis for insert to authenticated with check (id = auth.uid() and oculto = false);
create policy "perfil proprio editar" on public.perfis for update to authenticated using (id = auth.uid()) with check (id = auth.uid());
create policy "perfil proprio apagar" on public.perfis for delete to authenticated using (id = auth.uid());

-- a pessoa não pode se "desocultar" sozinha: trava a coluna oculto
create or replace function public.trava_oculto()
returns trigger language plpgsql as $$
begin
  if current_user in ('authenticated','anon') and new.oculto is distinct from old.oculto then
    new.oculto := old.oculto;
  end if;
  return new;
end;
$$;
drop trigger if exists perfis_trava_oculto on public.perfis;
create trigger perfis_trava_oculto before update on public.perfis
  for each row execute function public.trava_oculto();

-- pedidos, denúncias e mensagens: sem acesso direto, só pelas funções lá embaixo

-- ============ FUNÇÕES ============

-- quem eu não devo ver: oculto, quem eu denunciei e quem me denunciou
create or replace function public.bloqueado(p_eu uuid, p_outro uuid)
returns boolean
language sql stable security definer set search_path = public
as $$
  select coalesce((select oculto from public.perfis where id = p_outro), true)
      or exists (select 1 from public.denuncias d
                 where (d.de = p_eu and d.para = p_outro) or (d.de = p_outro and d.para = p_eu));
$$;
revoke execute on function public.bloqueado(uuid, uuid) from public, anon, authenticated;

-- tira acento e deixa minúsculo (pra "São Paulo" = "sao paulo")
create or replace function public.sem_acento(t text)
returns text language sql immutable
as $$ select lower(btrim(translate(coalesce(t,''),
  'ÁÀÂÃÄÅáàâãäåÉÈÊËéèêëÍÌÎÏíìîïÓÒÔÕÖóòôõöÚÙÛÜúùûüÇçÑñ',
  'AAAAAAaaaaaaEEEEeeeeIIIIiiiiOOOOOoooooUUUUuuuuCcNn'))) $$;

-- busca: dá nota pra cada pessoa
drop function if exists public.buscar_outro_eu(int, text, text, text, text, int, text[]);
drop function if exists public.buscar_outro_eu(int, text, text, text, text, text, int, text[]);
create or replace function public.buscar_outro_eu(
  p_idade int, p_signo text, p_pais text, p_uf text, p_cidade text, p_hora text, p_ano int, p_gostos text[]
)
returns table (id uuid, apelido text, idade int, pais text, uf text, estado_nome text, cidade text, signo text, hora text, ano int, gostos text[], pct int, status text)
language sql stable security definer set search_path = public
as $$
  with eu as (
    select e.id from public.perfis e where e.id = auth.uid() and not e.oculto
  ),
  c as (
    select p.*,
      (case when p_idade is not null then greatest(0, 30 - abs(p.idade - p_idade) * 8) else 0 end)
      + (case when coalesce(p_signo,'') <> '' and p.signo = p_signo then 25 else 0 end)
      + (case when coalesce(p_hora,'') <> '' and p.hora = p_hora then 15 else 0 end)
      + (case when p_ano is not null and p.ano = p_ano then 10
              when p_ano is not null and abs(p.ano - p_ano) = 1 then 5 else 0 end)
      + (case when coalesce(cardinality(p_gostos),0) > 0
              then 20.0 * (select count(*) from unnest(p.gostos) g where g = any(p_gostos)) / cardinality(p_gostos)
              else 0 end)
      -- lugar: mesma cidade 10, mesmo estado 7, mesmo país 4
      + (case when coalesce(p_cidade,'') <> '' and p.pais = coalesce(nullif(p_pais,''), p.pais)
                   and public.sem_acento(p.cidade) = public.sem_acento(p_cidade) then 10
              when coalesce(p_uf,'') <> '' and p.pais = coalesce(nullif(p_pais,''), p.pais) and p.uf = p_uf then 7
              when coalesce(p_pais,'') <> '' and p.pais = p_pais then 4
              else 0 end) as pts
    from public.perfis p
    cross join eu
    where p.id <> eu.id
      and not p.oculto
      and not exists (select 1 from public.denuncias d
                      where (d.de = eu.id and d.para = p.id) or (d.de = p.id and d.para = eu.id))
  ),
  m as (
    select (case when p_idade is not null then 30 else 0 end)
         + (case when coalesce(p_signo,'') <> '' then 25 else 0 end)
         + (case when coalesce(p_hora,'') <> '' then 15 else 0 end)
         + (case when p_ano is not null then 10 else 0 end)
         + (case when coalesce(cardinality(p_gostos),0) > 0 then 20 else 0 end)
         + (case when coalesce(p_pais,'') <> '' or coalesce(p_uf,'') <> '' or coalesce(p_cidade,'') <> '' then 10 else 0 end) as mx
  )
  select c.id, c.apelido, c.idade, c.pais, c.uf, c.estado_nome, c.cidade, c.signo, c.hora, c.ano, c.gostos,
         (case when m.mx > 0 then round(c.pts * 100.0 / m.mx) else 0 end)::int as pct,
         (case when exists (select 1 from public.pedidos x where x.de = c.id and x.para = auth.uid() and x.status = 'aceito')
               then 'aceito' else pe.status end) as status
  from c
  cross join m
  left join public.pedidos pe on pe.de = auth.uid() and pe.para = c.id
  order by pct desc, c.criado_em desc
  limit 20;
$$;

-- manda pedido. se a outra pessoa já tinha mandado pra você, vira match na hora
create or replace function public.enviar_pedido(p_para uuid)
returns text
language plpgsql security definer set search_path = public
as $$
declare
  v_hoje int;
begin
  if not exists (select 1 from public.perfis where id = auth.uid()) then
    raise exception 'Crie seu perfil primeiro';
  end if;
  if exists (select 1 from public.perfis where id = auth.uid() and oculto) then
    raise exception 'Seu perfil está em análise';
  end if;
  if p_para = auth.uid() or public.bloqueado(auth.uid(), p_para) then
    raise exception 'Pessoa não encontrada';
  end if;

  select count(*) into v_hoje from public.pedidos where de = auth.uid() and criado_em > now() - interval '1 day';
  if v_hoje >= 20 then raise exception 'Limite de 20 pedidos por dia. Volte amanhã!'; end if;

  if exists (select 1 from public.pedidos where de = p_para and para = auth.uid() and status = 'pendente') then
    update public.pedidos set status = 'aceito' where de = p_para and para = auth.uid();
    insert into public.pedidos (de, para, status) values (auth.uid(), p_para, 'aceito')
      on conflict (de, para) do update set status = 'aceito';
    return 'aceito';
  end if;

  insert into public.pedidos (de, para) values (auth.uid(), p_para) on conflict (de, para) do nothing;
  return 'pendente';
end;
$$;

-- aceitar ou recusar um pedido que chegou pra você
create or replace function public.responder_pedido(p_id bigint, p_aceitar boolean)
returns void
language sql security definer set search_path = public
as $$
  update public.pedidos
     set status = case when p_aceitar then 'aceito' else 'recusado' end
   where id = p_id and para = auth.uid() and status = 'pendente';
$$;

-- lista de pedidos (recebidos e enviados)
drop function if exists public.meus_pedidos();
create or replace function public.meus_pedidos()
returns table (pid bigint, tipo text, outro uuid, apelido text, idade int, pais text, uf text, estado_nome text, cidade text, signo text, gostos text[], status text, criado_em timestamptz)
language sql stable security definer set search_path = public
as $$
  select * from (
    select pe.id, 'recebido'::text, p.id, p.apelido, p.idade, p.pais, p.uf, p.estado_nome, p.cidade, p.signo, p.gostos,
           pe.status, pe.criado_em
      from public.pedidos pe
      join public.perfis p on p.id = pe.de
     where pe.para = auth.uid() and not public.bloqueado(auth.uid(), p.id)
    union all
    -- quem mandou nunca fica sabendo que foi recusado
    select pe.id, 'enviado'::text, p.id, p.apelido, p.idade, p.pais, p.uf, p.estado_nome, p.cidade, p.signo, p.gostos,
           (case when pe.status = 'recusado' then 'pendente' else pe.status end), pe.criado_em
      from public.pedidos pe
      join public.perfis p on p.id = pe.para
     where pe.de = auth.uid() and not public.bloqueado(auth.uid(), p.id)
  ) x
  order by 13 desc
  limit 100;
$$;

-- denunciar: some da sua busca na hora.
-- "parece menor de 18" esconde a pessoa de todo mundo na hora.
-- outros motivos escondem de todo mundo quando 3 pessoas diferentes denunciarem.
create or replace function public.denunciar(p_para uuid, p_motivo text)
returns void
language plpgsql security definer set search_path = public
as $$
begin
  if not exists (select 1 from public.perfis where id = auth.uid()) then
    raise exception 'Crie seu perfil primeiro';
  end if;
  if not exists (select 1 from public.perfis where id = p_para) or p_para = auth.uid() then
    raise exception 'Pessoa não encontrada';
  end if;
  if (select count(*) from public.denuncias where de = auth.uid() and criado_em > now() - interval '1 day') >= 20 then
    raise exception 'Limite de denúncias por dia';
  end if;

  insert into public.denuncias (de, para, motivo) values (auth.uid(), p_para, p_motivo)
    on conflict (de, para) do update set motivo = excluded.motivo, criado_em = now();

  if p_motivo = 'menor' or (select count(*) from public.denuncias where para = p_para) >= 3 then
    update public.perfis set oculto = true where id = p_para;
  end if;
end;
$$;

-- tem match com essa pessoa? (pedido aceito em qualquer direção e ninguém bloqueado)
create or replace function public.tem_match(p_eu uuid, p_outro uuid)
returns boolean
language sql stable security definer set search_path = public
as $$
  select exists (select 1 from public.pedidos
                  where status = 'aceito'
                    and ((de = p_eu and para = p_outro) or (de = p_outro and para = p_eu)))
     and not public.bloqueado(p_eu, p_outro)
     and not coalesce((select oculto from public.perfis where id = p_eu), true);
$$;
revoke execute on function public.tem_match(uuid, uuid) from public, anon, authenticated;

-- manda mensagem no chat
create or replace function public.enviar_mensagem(p_para uuid, p_texto text)
returns bigint
language plpgsql security definer set search_path = public
as $$
declare
  v_id bigint;
  v_txt text := btrim(coalesce(p_texto, ''));
begin
  if v_txt = '' then raise exception 'Mensagem vazia'; end if;
  if char_length(v_txt) > 500 then raise exception 'Mensagem muito grande (máximo 500 letras)'; end if;
  if not public.tem_match(auth.uid(), p_para) then raise exception 'Esse chat não está disponível'; end if;
  if (select count(*) from public.mensagens where de = auth.uid() and criado_em > now() - interval '1 minute') >= 20 then
    raise exception 'Calma! Muitas mensagens seguidas, espere um pouco';
  end if;
  insert into public.mensagens (de, para, texto) values (auth.uid(), p_para, v_txt) returning id into v_id;
  return v_id;
end;
$$;

-- lê o chat com uma pessoa (só as mensagens novas depois de p_depois)
create or replace function public.ler_mensagens(p_outro uuid, p_depois bigint default 0)
returns table (id bigint, minha boolean, texto text, criado_em timestamptz)
language sql stable security definer set search_path = public
as $$
  select m.id, m.de = auth.uid(), m.texto, m.criado_em
    from public.mensagens m
   where public.tem_match(auth.uid(), p_outro)
     and least(m.de, m.para) = least(auth.uid(), p_outro)
     and greatest(m.de, m.para) = greatest(auth.uid(), p_outro)
     and m.id > coalesce(p_depois, 0)
   order by m.id
   limit 300;
$$;

-- contador da página inicial
create or replace function public.contar_pessoas()
returns int
language sql stable security definer set search_path = public
as $$ select count(*)::int from public.perfis where not oculto; $$;

-- apaga tudo da pessoa (perfil, pedidos, mensagens, denúncias e o login)
create or replace function public.apagar_meus_dados()
returns void
language sql security definer set search_path = public, auth
as $$ delete from auth.users where id = auth.uid(); $$;

-- pra você moderar: lista de quem tá escondido e por quê
-- (abre no Table Editor > fila_moderacao; só você vê, não aparece no site)
drop view if exists public.fila_moderacao;
create view public.fila_moderacao with (security_invoker = true) as
select p.id, p.apelido, p.idade, p.pais, p.uf, p.cidade, p.oculto, p.criado_em,
       count(d.id) as denuncias,
       string_agg(distinct d.motivo, ', ') as motivos
  from public.perfis p
  join public.denuncias d on d.para = p.id
 group by p.id
 order by p.oculto desc, count(d.id) desc;
revoke all on public.fila_moderacao from anon, authenticated;

-- conversas entre quem denunciou e quem foi denunciado (pra você ler e decidir)
drop view if exists public.chats_denunciados;
create view public.chats_denunciados with (security_invoker = true) as
select d.id as denuncia, d.motivo, pd.apelido as quem_denunciou, pp.apelido as denunciado, pp.id as denunciado_id,
       pa.apelido as autor, m.texto, m.criado_em
  from public.denuncias d
  join public.perfis pd on pd.id = d.de
  join public.perfis pp on pp.id = d.para
  join public.mensagens m on least(m.de, m.para) = least(d.de, d.para) and greatest(m.de, m.para) = greatest(d.de, d.para)
  join public.perfis pa on pa.id = m.de
 order by d.id desc, m.id;
revoke all on public.chats_denunciados from anon, authenticated;

-- o site só mexe direto na tabela perfis (as regras RLS lá em cima continuam valendo)
grant usage on schema public to anon, authenticated;
grant select, insert, update, delete on public.perfis to authenticated;
revoke all on public.pedidos, public.denuncias, public.mensagens from anon, authenticated;

-- quem pode chamar o quê
revoke execute on function public.buscar_outro_eu(int, text, text, text, text, text, int, text[]) from public, anon;
revoke execute on function public.enviar_pedido(uuid) from public, anon;
revoke execute on function public.responder_pedido(bigint, boolean) from public, anon;
revoke execute on function public.meus_pedidos() from public, anon;
revoke execute on function public.denunciar(uuid, text) from public, anon;
revoke execute on function public.apagar_meus_dados() from public, anon;
revoke execute on function public.enviar_mensagem(uuid, text) from public, anon;
revoke execute on function public.ler_mensagens(uuid, bigint) from public, anon;
grant execute on function public.enviar_mensagem(uuid, text) to authenticated;
grant execute on function public.ler_mensagens(uuid, bigint) to authenticated;
grant execute on function public.buscar_outro_eu(int, text, text, text, text, text, int, text[]) to authenticated;
grant execute on function public.enviar_pedido(uuid) to authenticated;
grant execute on function public.responder_pedido(bigint, boolean) to authenticated;
grant execute on function public.meus_pedidos() to authenticated;
grant execute on function public.denunciar(uuid, text) to authenticated;
grant execute on function public.apagar_meus_dados() to authenticated;
grant execute on function public.contar_pessoas() to anon, authenticated;

-- avisa o supabase que o banco mudou
notify pgrst, 'reload schema';
