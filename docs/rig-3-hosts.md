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
aberta para os outros dois hosts; health nunca sai do loopback.
Manifestos vivem ≤ 1 h (vida do anúncio dentro do bootstrap): re-planejar
com `--sequence=N+1` antes de expirar e reiniciar os nós com os arquivos
novos — os pins `trustMinSequence`/`bootstrapMinSequence` do config
impedem rollback para o plano anterior. Revogar um nó = novo plano sem
ele (ou com revogação no trust manifest) + restart; hot-apply existe no
perfil (`applyTrustManifest`), mas o rig-node ainda não o expõe — é o
próximo slice se o restart incomodar.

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
burst 128, refill 100/s). O bench expôs um bug real do child do
testnet3 — `direct-send` destruía o socket após pausa fixa de 50 ms e
perdia bursts grandes ainda na fila; agora espera drenar
(`writableLength`) antes de destruir.

## Falta só o operador (Lucas)

1. CA/emissor dos certificados `zion:node:<nodeId>` (e rotação/revogação).
2. Os 3 hosts públicos (provedores/regiões distintos — ver rho no
   testnet3), domínios/IPs e pin do operador.
3. Genesis oficial do rig e governança bootstrap/relay; se o modo
   público um dia vira padrão.
