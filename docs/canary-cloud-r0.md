# Canário Zion cloud-only R$0 — sem PC/celular do Lucas

Decisão Lucas 18/12/2026: PC não fica 72h ligado. Troca por nuvens free existentes.

## Arquitetura honesta
- Peer A e Peer B: 2 runners GitHub Actions `ubuntu-latest` (repo público, minutos inclusos), janelas ≤295 min, cron a cada 5h.
- Hub: Render Free existente `zion-canary-hub.onrender.com` (já Live, $0, teto duro 500 MB).
- **72h ACUMULADAS em janelas** (≥15 janelas de ~5h), **nunca 72h contínuas**. Manifesto separa acumuladas × maior trecho contínuo, sessões e gaps.
- ASNs: runners Actions compartilham ASN Azure; Render é outro → **2 ASNs declarados**, não 3. Veredito máximo `pass-with-restrictions`.
- Sem conta nova, sem cartão, sem PC/celular. Se minutos/banda deixarem de ser free, parar — não cobrar.

## Pré-requisito único (Lucas, fora do chat)
Repo GitHub → Settings → Secrets and variables → Actions → New repository secret:
`ZION_CANARY_TOKEN` = mesmo token já definido no Render. Token nunca no chat/Git.

## Critérios bloqueantes
0 bytes corrompidos; recuperação peer-ack 100%; drill de queda por janela (restart de peer entre janelas conta como gap+recuperação, registrado); tráfego ≤500 MB; custo R$0 exato; claim acumulado ≠ contínuo.

## Falha da janela 1 (run 50373562906) e correção
Ambos os peers rodaram os 295 min completos e saíram com exit 1 no fim:
um único probe perdido condenava `fragmentsRecovered == fragmentsSent`
para sempre, janela limpa tinha zero drills (gate de recuperação
impossível) e o gate exigia 3 ASNs contra os 2 declarados acima.
Correção: retry com seq novo (hub recusa replay do mesmo seq), drill
deliberado no meio da janela, sessões por conexão e gate pelo ASN
declarado, teto `pass-with-restrictions` mantido. Anotações Node 20
das actions v4 são só aviso; atualizar actions exige permissão
Workflows (via GPT).

## Falha da janela curta (run 50423157647) e correção
Janela de 10 min pós-PR #249: ambos os peers exit 1. Causas reproduzidas
localmente (hub + 2 peers, token sintético): (1) resposta `no-peer` é
instantânea, então os 3 retries sem pausa queimavam em milissegundos
enquanto o outro peer ainda subia ou reconectava do drill simultâneo;
(2) o loop de reconexão usava o deadline cru e churnava milhares de
sessões zero-length na cauda da janela (~400 KB de tráfego numa janela
local de 1 min, manifesto rejeitado pelo agregador como
`session-interval`); (3) o peer que começa depois sondava após o fim da
janela do outro. Correção só no cliente (hub Render inalterado): retry
do probe lógico com pausa e orçamento limitado dentro do intervalo,
bound único de fim de sondagem, fragmento `bye` (seq sentinela, nunca
contado como probe) com drain curto e exclusão explícita
(`probesPeerEnded`) de probe em voo no fim da janela do peer, e descarte
de sessões zero-length. Peer ausente a janela toda continua `fail`
(controle negativo local). Horas acumuladas válidas até aqui: **0** —
nenhuma janela passou; tempo de parede das runs falhas/cancelada não
conta como evidência.

Auditoria rodada 35 sobre essa correção achou e corrigiu mais três
defeitos (testes de regressão locais hub+2 peers): hub fora a janela
toda saía com exit 0 (CI verde) apesar do verdict `fail`
(`fragmentsSent === fragmentsRecovered === 0`) — exit agora segue o
verdict; cada reconexão falha contava um drill sem flag pendente,
tornando a recuperação após cold start do hub matematicamente
impossível — agora é um drill recuperável por episódio de queda; e o
agregador aceitava sessões datadas no futuro — agora inválidas
(`session-in-future`, tolerância de relógio de 5 min), horas não são
pré-reivindicáveis. Horas válidas seguem **0**.

## Agregação das janelas
Manifestos dos artefatos são somados por `scripts/canary-aggregate-manifests.mjs`
(união de horas, gaps, corrompidos, recovery, drills, tráfego, R$0, teto
2 ASN, fail-closed) — ver `docs/canary-manifest-aggregator.md`.
