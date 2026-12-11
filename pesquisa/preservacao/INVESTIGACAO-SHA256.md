# Investigação da divergência de SHA-256 — bundle de preservação v0.33.32

Data: 2026-12-11. Escopo: o ZIP na raiz não foi alterado, movido nem
apagado; apenas os manifestos de texto foram corrigidos e esta
investigação foi registrada. Nenhum arquivo foi deletado.

## Divergência encontrada

- Manifestos (`SHA256SUMS-zion-master-v0.33.32.txt` e
  `SHA256SUMS-MASTER-PRESERVATION-2026-10-10.txt`, cópias idênticas,
  blob `36d0755fde8e13df30e64202e21c8c38198024f8`):
  `e0d7ae6ac2ed68f4dda1f975204df360be6c68ca79be4a86829d25430311f74a`
- ZIP versionado `zion-master-preservation-v0.33.32.zip`:
  13.828.012 bytes, blob Git `76e04a5af7abc87210b777d3355792ab7d4d3370`,
  SHA-256 recalculado:
  `bdc15940baa23909775932bb0ae333693679cba12a650f890439879067dc332a`

## Evidências

1. Linha do tempo no histórico do repositório (UTC, 2026-10-10):
   - `01:39:58` — commit `f08d8126c64d06e2cd7f6028f0d6d4032d68b1cb`
     ("docs: publish recalculated Zion archive checksum") publica o
     primeiro manifesto com `e0d7ae6a…`;
   - `01:45:05` — commit `9e2c2cd8f7f3094a8a4b129f527b30a37a4f5c12`
     publica a segunda cópia, idêntica;
   - `02:20:27` — commit `df7fe186ada14ee63712aef75f8626042301386f`
     ("Add files via upload") adiciona o ZIP, cerca de 35–40 minutos
     depois dos manifestos.
   Ou seja: os manifestos foram publicados antes de o ZIP existir no
   repositório e descrevem um build/empacotamento anterior ao upload,
   não o artefato efetivamente versionado.
2. O ZIP nunca foi alterado depois do upload: é o único commit que toca
   esse caminho em todo o histórico. Não há evidência de alteração ou
   corrupção posterior.
3. Integridade interna do ZIP: 399 entradas, teste de CRC/estrutura sem
   erro, e o manifesto interno `SHA256SUMS.txt` confere em 379/379
   arquivos. O artefato está íntegro e autoconsistente.
4. A cópia local do ZIP tem o mesmo tamanho e o mesmo blob SHA-1 do
   arquivo remoto, e o SHA-256 recalculado localmente é `bdc15940…`,
   confirmando que não é erro de cálculo nem divergência local/remoto.

## Conclusão e correção

A causa é manifesto de outra versão (build anterior ao upload), não ZIP
corrompido nem erro de cálculo. Por isso os dois manifestos foram
corrigidos para `bdc15940…`, sem tocar no ZIP. O valor anterior
`e0d7ae6a…` fica preservado neste documento para proveniência.

Verificação (a partir da raiz do repositório, onde o ZIP ainda está):

```sh
sha256sum -c pesquisa/preservacao/SHA256SUMS-zion-master-v0.33.32.txt
```

## Pendência que continua aberta: mover o ZIP

O ZIP continua na raiz porque não há rota viável de push direto no
ambiente do agente: o conector GitHub só grava texto UTF-8 (não move
binário de 13,8 MB), o `gh` não está autenticado e a rota SSH para
`git@github.com` é recusada/resetada pela rede do ambiente; o clone
local também está atrás da `main` e com alterações locais, então não é
base segura. Para concluir, o dono do repositório precisa, com
credencial própria de push (ou concedendo `workflows` + `contents` ao
GitHub App), executar em clone atualizado:

```sh
git mv zion-master-preservation-v0.33.32.zip pesquisa/preservacao/
# atualizar a URL raw em .github/workflows/restore-preserved-source.yml
# para .../main/pesquisa/preservacao/zion-master-preservation-v0.33.32.zip
# e o caminho no manifesto (ou verificar a partir de pesquisa/preservacao/)
```

Nada foi deletado nesta correção.
