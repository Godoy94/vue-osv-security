# OSV Security Scanner

Scanner de vulnerabilidades open-source construído com **Vue 3.5.48** (`<script setup lang="ts">`, Composition API + composables) e **TypeScript**, consumindo a **OSV.dev API** (pública e sem chave de API).

![Captura de tela do OSV Security Scanner](docs/screenshot.png)

## Funcionalidades

- **Consulta por pacote** nos ecossistemas npm, PyPI, Go, Crates.io, Maven, RubyGems, Packagist e NuGet, com versão opcional.
- **Consulta direta por ID** (CVE, GHSA, PYSEC etc.) usando `/v1/vulns/{id}`.
- **Exemplos rápidos** de pacotes vulneráveis conhecidos.
- **Severidade** a partir do banco de dados ou calculada pela nota base **CVSS v3** do vetor, com badges coloridas.
- **Resumo por severidade** (crítica, alta, média, baixa, desconhecida) com filtro clicável.
- **Versões afetadas e corrigidas** extraídas dos intervalos `introduced` / `fixed` / `last_affected`.
- **Detalhes expansíveis**: descrição, vetor CVSS, aliases, pacotes afetados, CWE e referências.
- **Paginação automática** dos resultados do OSV e opção de ocultar vulnerabilidades retiradas.
- **Histórico de auditorias** salvo no `localStorage`, com reexecução e remoção.
- **Estados inicial, de carregamento, erro com nova tentativa e “nenhuma vulnerabilidade”**.

## API utilizada

- Consulta: `POST https://api.osv.dev/v1/query` com `{ "package": { "name": "lodash", "ecosystem": "npm" }, "version": "4.17.15" }`
- Detalhe: `GET https://api.osv.dev/v1/vulns/{id}`

## Stack

- **Vue 3.5.48** (Composition API + `<script setup lang="ts">` + composables)
- **TypeScript 6** (modo estrito + `vue-tsc`)
- **Vite 8** + `@vitejs/plugin-vue`
- **Vitest 5** + `@vue/test-utils` + jsdom (testes com `fetch` mockado, sem rede)
- **ESLint 10** + `eslint-plugin-vue` + `typescript-eslint`
- **GitHub Actions** (CI em Node 22: lint, testes e build)

## Estrutura de pastas

```text
src/
├── components/ (ScanForm, VulnerabilityCard, SeverityBadge, StatePanel)
├── composables/ (useLocalStorage, useAuditHistory)
├── services/ (osvApi)
├── types/ (osv)
├── utils/ (severity: CVSS, severidade, intervalos de versões)
├── App.vue
├── main.ts
└── style.css
```

## Como rodar

```bash
npm install
npm run dev      # servidor de desenvolvimento
npm run lint     # ESLint
npm test         # testes unitários e de componente
npm run build    # checagem de tipos + build de produção
npm run preview  # pré-visualiza o build
```

Nenhuma chave de API é necessária.
