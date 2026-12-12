# Protótipo witness cosigning (pesquisa, não runtime)

Origem: `pesquisa/IDEIA-WITNESS-COSIGNING-ANTI-ROLLBACK-2026-12-11.md`.
Checkpoint Merkle (tamanho+raiz), prova de consistência RFC 6962/9162,
witness Ed25519 que persiste o último checkpoint e recusa fork/rollback,
quórum k-de-n. Testes: `node --test pesquisa/witness-cosigning/`.
Limites: witness verifica consistência, não completude; sem transporte,
sem persistência em disco, sem integração ao runtime — decisão de Lucas.

Atualização 2026-12-12: promovido a módulo opt-in do runtime em
`src/witness-cosigning.js` (limites fail-closed, quórum com chaves
distintas, restauração do último checkpoint), sem fiação em caminho
default, sem transporte/persistência em disco.
