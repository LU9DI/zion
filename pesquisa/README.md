# Pesquisa, auditorias e preservação

Esta pasta separa do código de produção tudo que é experimento, pesquisa,
auditoria histórica e artefato de preservação/backup. Nada aqui é importado
pelo runtime, pela suíte de testes ou pelo build.

## Conteúdo

- `auditorias/` — relatórios `AUDIT_*.md` por versão (v0.33.8–v0.33.32),
  incluindo `AUDIT_CURRENT_ZION.md`, que continua sendo a referência dos
  release gates citados no `README.md` e no `SECURITY.md` da raiz.
- `preservacao/` — manifestos `SHA256SUMS-*.txt`,
  `CONTINUITY_RECOVERY.md` (proveniência e limites) e
  `INVESTIGACAO-SHA256.md` (investigação da divergência de hash) do bundle
  de preservação v0.33.32. O ZIP `zion-master-preservation-v0.33.32.zip`
  (13.828.012 bytes) permanece temporariamente na raiz: a rota de escrita
  disponível (conector GitHub) só grava arquivos de texto UTF-8 e não
  move binários, não há login `gh` nem rota SSH de push utilizável no
  ambiente do agente, e o workflow manual
  `.github/workflows/restore-preserved-source.yml` baixa o ZIP da raiz.
  Mover o ZIP para cá exige um `git mv` com credencial de push direto do
  dono do repositório (e atualizar a URL desse workflow no mesmo commit;
  via GitHub App isso também exige a permissão `workflows`).
  Verificação a partir da raiz:
  `sha256sum -c pesquisa/preservacao/SHA256SUMS-zion-master-v0.33.32.txt`.
  Os manifestos foram corrigidos em 2026-12-11 para o SHA-256 real do ZIP
  versionado, `bdc15940baa23909775932bb0ae333693679cba12a650f890439879067dc332a`;
  o valor anterior (`e0d7ae6a…`, de um build anterior ao upload) e as
  evidências estão preservados em `preservacao/INVESTIGACAO-SHA256.md`.
  O ZIP não foi alterado.

## O que fica fora daqui (produção e testes)

- `src/`, `cloud/`, `rust-core/`, `migrations/` e `scripts/` — código de
  produção e ferramentas operacionais referenciadas no `package.json`/CI
  (inclui demos e diagnósticos usados como smoke test/CLI).
- `test/` — suíte de testes onde o `node --test` espera, incluindo as
  fixtures TLS de `test/fixtures/witness-tls/` e
  `scripts/test-fixtures/witness-crash-injector.mjs`, usadas pelos testes.
- `docs/` — documentação do produto/protocolo (arquitetura, whitepaper,
  threat model, contratos), referenciada pelo README e pelo SECURITY.
- Raiz — `README.md`, `CHANGELOG.md`, `SECURITY.md`, `CONTRIBUTING.md`,
  `AGENTS.md`/`CLAUDE.md`, manifestos (`package.json`, `Cargo.toml`) e
  lockfiles, nos lugares que as ferramentas esperam.

Novos experimentos, relatórios e artefatos de backup devem nascer aqui,
não na raiz nem misturados ao código de produção.
