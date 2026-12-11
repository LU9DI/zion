# Pesquisa, auditorias e preservação

Esta pasta separa do código de produção tudo que é experimento, pesquisa,
auditoria histórica e artefato de preservação/backup. Nada aqui é importado
pelo runtime, pela suíte de testes ou pelo build.

## Conteúdo

- `auditorias/` — relatórios `AUDIT_*.md` por versão (v0.33.8–v0.33.32),
  incluindo `AUDIT_CURRENT_ZION.md`, que continua sendo a referência dos
  release gates citados no `README.md` e no `SECURITY.md` da raiz.
- `preservacao/` — manifestos `SHA256SUMS-*.txt` e
  `CONTINUITY_RECOVERY.md` (proveniência e limites) do bundle de
  preservação v0.33.32. O ZIP `zion-master-preservation-v0.33.32.zip`
  (~13,8 MB) permanece temporariamente na raiz: a rota de escrita
  disponível (conector GitHub) só grava arquivos de texto UTF-8 e não
  move binários sem apagar o original, e o workflow manual
  `.github/workflows/restore-preserved-source.yml` baixa o ZIP da raiz.
  Mover o ZIP para cá exige um `git mv` com credencial de push direto
  (e atualizar a URL desse workflow no mesmo commit). Verificação a
  partir da raiz: `sha256sum -c pesquisa/preservacao/SHA256SUMS-zion-master-v0.33.32.txt`.
  Atenção: os manifestos registram `e0d7ae6a…`, mas o ZIP versionado tem
  SHA-256 `bdc15940…` — divergência pré-existente à reorganização,
  registrada aqui sem alterar o artefato nem os manifestos.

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
