# Zion — opção B (gratuita): plano operacional, sem canary

Estado verificado ao vivo 2026-12-21: main `1c9a8c1` (19/12, merge #252);
PRs abertos: #253/#254/#255 Dependabot + drafts antigos #62–#68. Canary
0/72h travado. Hubs Render `zion-canary-hub`/`aegis-wan-hub` suspensos —
não reativar. AEGIS não tocado.

## Topologia proposta (5 nós, 4 domínios, 2 observadores)

| Papel | Onde | Domínio de falha | Notas |
|---|---|---|---|
| Nó 1 bootstrap+relay | PC via Tailscale | casa/ISP/energia | só com ordem de Lucas; leitura atual não autoriza rodar nó |
| Nó 2 | Celular Android 4G/5G | operadora móvel | CGNAT esperado: relay-first; bateria/dados |
| Nó 3 | Railway Free | Railway | dorme após 5–10 min sem tráfego de saída: heartbeat de saída obrigatório ou conta como churn medido |
| Nó 4 | EC2 AWS Free Plan | AWS | só se cadastro passar sem cartão; senão cai e sobram 3 domínios = reprova |
| Nó 5 | Railway Free (2º serviço) | Railway (mesmo) | redundância intra-domínio, não conta como domínio novo |
| Observador 1 | Cloudflare Workers | Cloudflare | só probe/coleta; 10 ms CPU/invocação |
| Observador 2 | Android ou PC (domínio distinto do obs. 1) | móvel/casa | independente do obs. 1 |

Coleta: 14 dias, receipts hash-chain (runbook existente), stranger probe,
churn/revogação nos marcos do runbook `docs/canary-runbook.md` (3 hosts —
precisa estender p/ 5 nós antes de qualquer GO).

## Provedores gratuitos (pesquisa web 2026-12-21, sem criar contas)

- **Railway Free**: $0, sem cartão, $5/mês de uso (não acumula), 1 projeto/
  até 3 serviços, 1 vCPU/0,5 GB por serviço, volume 0,5 GB; serviço dorme
  sem tráfego de saída; estourou o crédito, para até o próximo ciclo.
  Trial de conta nova: 30 dias/$5 uma vez, também sem cartão.
  Fonte: https://docs.railway.com/pricing/free-plan
- **AWS Free Plan**: contas novas $100 + até $100 por atividades, 6 meses
  ou até acabar o crédito (conta fecha, sem cobrança no Free Plan); EC2
  t3/t4g micro/small elegíveis, uso sai dos créditos. Cadastro novo:
  "para a maioria" sem cartão (Google/GitHub/Apple/e-mail), mas a AWS pode
  pedir cartão p/ verificação de identidade ($1 hold) e o rollout é
  gradual — **não garantido sem cartão**. Se pedir cartão: parar.
- **Cloudflare Workers Free**: 100 mil req/dia, 10 ms CPU/invocação,
  128 MB, 50 subrequests; serve só como observador (probe leve), nunca nó.
  Fonte: https://developers.cloudflare.com/workers/platform/limits/?ref=marciotoledo.com
- **PC/celular**: custo zero, mas dependem de Lucas (ligado, app, dados).

## Checklist pré-voo fail-closed

Executável: `preflight-opcao-b.mjs <plano.json>` (dry-run, não conecta).
Reprova se: sem GO de Lucas; budget ≠ 0; cartão cadastrado; exposição
pior caso ≥1% ou premissas só simuladas; nós fora de 5–8; <4 domínios;
≠2 observadores ou observadores no mesmo domínio; provedor fora da
allowlist; qualquer referência a hub Render suspenso; coleta <14 dias.
Testes: 6/6 (`node --test preflight-opcao-b.test.mjs`).

Manual antes de qualquer GO: (1) exposição cenário D 0,52% refeita com
premissas medidas nos domínios reais (hoje é simulação; cenário A 1,83%
reprova); (2) CA/root custody + fingerprint; (3) TTL de manifesto 1h com
re-emissão horária automatizada nos 5 nós; (4) kill-switch testado em
dry-run; (5) Railway: heartbeat anti-sleep medido sem estourar $5/mês;
(6) AWS: confirmar Free Plan sem cartão na tela, sem concluir cadastro
sem ordem.

## Riscos

- Railway dormir = churn correlacionado com ociosidade, pode mascarar ou
  inflar falha; crédito $5 pode acabar antes dos 14 dias se CPU/RAM altos.
- AWS pedir cartão ou conta antiga inelegível ⇒ domínio AWS cai ⇒ só 3
  domínios ⇒ plano reprova (precisaria 4º domínio gratuito novo).
- Celular: CGNAT, troca de IP, bateria, plano de dados, app morto pelo SO.
- PC: HDD/energia/ISP; rodar nó no PC exige ordem explícita.
- 2 nós Railway = mesmo domínio; não inflar contagem de domínios.

## O que falta de Lucas decidir/fornecer

1. GO/NO-GO da opção B e dos cadastros Railway/AWS (sem cartão; se pedir, parar).
2. Autorizar nó no PC e app no celular Android (qual aparelho, dados 4G/5G).
3. CA/root: quem custodia, fingerprint.
4. Aceitar que exposição <1% precisa ser medida nos domínios reais antes
   de religar canary — simulação (D 0,52%) não basta.
5. PR desta fatia (preflight+plano) no LU9DI/zion: aprovar abertura; merge
   só com CI verde + aprovação. Nada foi aberto ainda.
