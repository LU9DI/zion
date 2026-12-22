# Ideias malha, adversarial e sandbox — 2026-12-22 (parte 2)

Registro sem promoção. Canary segue 0/72h NO-GO; nada aqui liga soak nem baixa gate de exposição <=1,0%.

## Estado/gargalo
- Smoke Ed25519 Railway, Android PASS (4G/5G não confirmado), observador Cloudflare, kill switch drill, CA/genesis no PC (privada só lá; backup offline pendente).
- DKG persistência cifrada+re-key: 0/40 mortes em modelo reconstruído; falta replay exato 3 seeds, 0 share stale, threat model share-at-rest.
- NO-GO: exposição <1% não medida, 4º domínio/ASN distinto inexistente (Render Free só smoke liveness, dorme ~15 min, não fecha gate), genesis/identidade pinados, decisão WSS vs mTLS, paridade/replay no deployado, alerta, scale-to-zero OFF e GO formal de Lucas.

## Visão: malha P2P storage+compute
- Troca justa: espaço/compute ocioso (ex. GPU madrugada) por crédito/prioridade; HPSI menor reduz banda/RAM por nó.
- Funciona: jobs independentes paralelos (camadas HPSI layer-by-layer, lotes benchmark). Não funciona: tensor-parallel tempo real 100B-500B via internet pública.
- Ordem: HPSI gate 14B + Zion soak 72h/4 domínios antes de inferência em malha. Ovo-e-galinha: prova externa primeiro como vitrine.

## Suíte adversarial (só sintético seguro, EICAR/hash sintético)
- Free-rider: proof-of-spacetime challenge-response; 100% mentirosos perdem crédito <T épocas, 0 honesto punido.
- Sybil: peso/quota por domínio de falha/ASN, rate-limit, exposição <=1,0% no modelo.
- Conteúdo/E2EE: barreira client-side antes de cifrar; servidor não lê blob; denúncia bloqueia share público.
- PQ: 0 downgrade Ed25519+ML-DSA-65/ML-KEM, 0 replay, 0 truncamento, 0 share stale.
- Anti-scraping: PoW leve/token-bucket sem travar honesto.
- Integrado: todos atacantes juntos, 0 perda honesta, 100% violações contidas. Gates em evidence_manifest/v1, limiares pré-declarados.

## Sandbox de jobs em nós não confiáveis
- Pacote assinado inputs_sha256, tetos CPU/RAM/tempo, sem internet livre/disco hospedeiro, container/microVM/Wasm, destruir após job.
- Anti-trapaça: amostra/críticos em 2 nós independentes, hash evidence_manifest/v1 confere; divergência perde crédito.
- Segredos/CA/dados pessoais fora da malha; só blobs públicos assinados. Jobs pequenos, checkpoint retomável, heterogeneidade assumida.
