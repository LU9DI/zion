# Rig de 3 hosts: preparo reproduzível, sem deploy

Marco mensurável entre o harness local (`docs/testnet3-harness.md`) e
uma testnet real: tudo que falta para subir 3 nós em hosts distintos
está em código/config/runbook, e o comportamento de 3 nós está medido
localmente. Nada aqui expõe serviço público, gasta, ou define CA/host:
essas seguem decisões do operador (Lucas).

## Peças

- `src/rig-plan.js` + `npm run rig:plan` — lado do operador. Entrada:
  chave do operador (offline, 0600), genesis, e `nodes.json` com
  `{name, host, port, announcement}` por host, onde `announcement` é o
  anúncio assinado pela identidade do próprio nó (o operador nunca
  segura chave privada de nó). Saída por nó, sem sobrescrever:
  `config.json`, `trust-manifest.json`, `bootstrap-manifest.json`.
  Recusa: menos de 3 nós, nome/host/nodeId duplicados, hosts no mesmo
  /24 ou /64, host privado/loopback/hostname, anúncio que não verifica
  ou não bate com host/porta, TTL acima da vida do anúncio (1 h).
- `src/rig-node.js` + `npm run rig:node` — lado do host. Config fechada
  (campo desconhecido = recusa; segredo inline não existe, só caminhos),
  arquivos limitados e não-symlink, chaves privadas 0600, perfil
  public-network validado (mTLS identity binding, allowlist/revogações
  do trust manifest assinado, subnet rate tier, seeds com diversidade)
  e `IntegrityGuard` verificando o manifesto de release assinado antes
  do listen. O nó deriva join/relay exatamente das listas validadas do
  perfil. Health/métricas em `127.0.0.1:<healthPort>` (`/healthz`,
  `/metrics`, JSON, sem material de chave) — nunca expor essa porta.
- `src/rig-bench.js` + `npm run rig:bench` — medição local de 3 nós
  (join, latência, throughput, falha de 1 nó), JSON, exit ≠ 0 se gate
  falhar. Loopback mirror igual ao testnet3.

## Runbook (quando houver 3 hosts + CA)

Por host, fora do repo, diretório do nó com: `identity.key` (Ed25519,
0600), `tls.key` (0600), `tls.crt` com SAN `URI:zion:node:<nodeId>`
emitido pela CA escolhida, `ca.crt`, `genesis.json`,
`integrity-manifest.json` + `integrity.pub` (release assinada offline,
`scripts/create-release-manifest.js`), e os 3 arquivos do plano.

```sh
# operador (offline): nodes.json montado dos anúncios públicos dos hosts
npm run rig:plan -- --operator-key=operator.key --genesis=genesis.json \
  --nodes=nodes.json --out=plan/ --sequence=1 --release-version=<versão>
# cada host: validar sem abrir socket, depois subir
npm run rig:node -- --config=<dir-do-nó>/config.json --check
npm run rig:node -- --config=<dir-do-nó>/config.json
curl -s 127.0.0.1:47480/healthz   # no próprio host
curl -s 127.0.0.1:47480/metrics   # joinOk, bookSize, conexões, relay
```

Firewall por host: só `<port>` (47471–47473 no plano de exemplo)
aberta para os outros dois hosts; health nunca sai do loopback
(bind `127.0.0.1` é o único caminho, sem superfície de config, e o
teste prova o endereço ligado). Host é sempre IP literal público:
hostname (superfície de DNS rebinding), privado/loopback/link-local,
TEST-NET, IPv4-mapped em hex (`::ffff:7f00:1`) e ranges especiais
IANA não-globais (discard, NAT64, Teredo, benchmarking, ORCHID,
SRv6) são recusados no plano e no perfil.
Manifestos vivem ≤ 1 h (vida do anúncio dentro do bootstrap; o plano
recusa anúncio que expira antes do TTL do manifesto): re-planejar
com `--sequence=N+1` antes de expirar. O trust manifest aplica a
quente, sem restart: substituir `trust-manifest.json` no host e
enviar `SIGHUP` ao processo (`rig.applyTrustManifest` verifica
operador pinado/rede/expiração/sequence estritamente maior e recusa
inteiro mantendo o anterior; revogações derrubam sessões vivas e
tombam book/relay). Bootstrap novo ainda exige restart com os
arquivos novos — os pins `trustMinSequence`/`bootstrapMinSequence`
do config impedem rollback para o plano anterior; persistir o maior
sequence aplicado como pin seguinte. Expiração sem sucessor falha
fechado (admissão/relay recusados), nunca degrada para aberto.
Revogar um nó = trust manifest novo com ele em `revokedNodeIds`
(fora de trusted/relay) + `SIGHUP`. Kill-switch = manifesto com
`trustedPeerIds=[operador]`, `relayNodeIds=[]` e todos os pares
revogados + `SIGHUP`: sessões caem, registro relay é recusado e
nenhum dial novo é admitido, sem restart. Pré-handshake: no máximo
8 sockets não-autenticados por /24|/64 (perfil força
`maxUnauthenticatedPerSubnet`), para uma subnet não encher os slots
de conexão com handshakes TLS parados antes de qualquer frame.
Rotação: certificado TLS novo da CA para o mesmo `zion:node:<nodeId>`
+ restart do host (fingerprint revogado entra no trust manifest do
plano seguinte); identidade do nó nova = nodeId novo = anúncio novo
+ plano novo com sequence maior em todos os hosts; chave do operador
nova = pin novo em todos os configs + manifestos re-assinados,
nunca reutilizar sequence. Recuperação após reinício: o nó relê
config/manifestos do disco, revalida perfil+integridade antes do
listen e rejoina pelos seeds assinados; persistir o maior sequence
já aplicado como pin do config seguinte, senão um restart pode
voltar ao plano anterior ainda não expirado. Segredos nunca entram
em config, manifesto ou log: só caminhos, chaves 0600 fora do repo.

## Evidência: local vs externa (não confundir)

Tudo medido abaixo é **local/loopback em um host** — prova o
protocolo, o plano e o entrypoint, não hosts independentes, WAN,
NAT real ou alfa externa. Evidência externa futura exige 3 hosts/
regiões realmente distintos, CA provisória controlada pelo
operador, 1 nó revogado, 1 reconexão recusada e run ID correlacionado
nos três hosts, com latência/perda/throughput/uptime/churn medidos
lá. Até isso existir, este rig é preparação local, não testnet alfa.

## Medição local (2026-12-16, loopback, 2 execuções)

| Métrica | Resultado |
|---|---|
| Perfil validado a partir do plano | 3/3 |
| Join (por nó) | 3/3, mediana 69–84 ms |
| Handshake (6 pares × 5) | 30/30, mediana 16–58 ms, p95 ≈ 400 ms (tier não-autenticado) |
| Direct mesh 1 KiB | 180/180, latência mediana 8–37 ms |
| Throughput a→b, 100 × 64 KiB | 100/100, 5,7–12,7 MiB/s de payload |
| Falha de 1 nó (kill -9 no node-c) | dial ao morto 0/2; sobreviventes 30/30 direct |

Leitura honesta: loopback em CPU compartilhada dá teto, não previsão
WAN; throughput também é limitado por desenho (rate limiter por peer:
burst 128, refill 100/s; tier de subnet 512/250 por s; tier
não-autenticado capacidade 16, refill 5/s por identidade — o p95 de
handshake acima é esse tier, não a rede). O relatório do bench
carrega o teto de desenho junto do throughput medido. O bench expôs um bug real do child do
testnet3 — `direct-send` destruía o socket após pausa fixa de 50 ms e
perdia bursts grandes ainda na fila; agora espera drenar
(`writableLength`) antes de destruir.

## Falta só o operador (Lucas)

1. CA/emissor dos certificados `zion:node:<nodeId>` (e rotação/revogação).
2. Os 3 hosts públicos (provedores/regiões distintos — ver rho no
   testnet3), domínios/IPs e pin do operador.
3. Genesis oficial do rig e governança bootstrap/relay; se o modo
   público um dia vira padrão.
