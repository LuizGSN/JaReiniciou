# JáReiniciou? — Diagnóstico e operações de suporte TI

![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?style=for-the-badge&logo=python) ![Node.js](https://img.shields.io/badge/Node.js-Express-339933?style=for-the-badge&logo=node.js) ![PostgreSQL](https://img.shields.io/badge/PostgreSQL-17-4169E1?style=for-the-badge&logo=postgresql) ![React](https://img.shields.io/badge/React-19-61DAFB?style=for-the-badge&logo=react) ![TypeScript](https://img.shields.io/badge/TypeScript-5-3178C6?style=for-the-badge&logo=typescript) ![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?style=for-the-badge&logo=docker)

**JáReiniciou?** *(internamente `jareiniciou`)* é uma plataforma criada para acelerar a triagem de chamados de **Suporte Técnico (N1/N2)** e dar visibilidade proativa sobre a saúde das estações de trabalho.

Combina um **agente CLI em Python** — diagnóstico da estação (relatórios offline em **HTML** e **JSON**), **menu inicial navegável**, **manutenção guiada para máquinas antigas** e **operações de suporte** — com um **backend REST em Node.js + PostgreSQL** e um **dashboard web em React + TypeScript**.

## ✨ Funcionalidades

### Agente (estação Windows)

- **Diagnóstico completo** com Health Score (0–100): uptime, CPU, RAM, disco, rede/gateway/DNS, ping, portas TCP, spooler e filas de impressoras, serviços críticos, top processos por RAM e eventos críticos do Windows (24h)
- **Menu inicial navegável** ao rodar só `jareiniciou`: linha atual destacada, confirmação antes de cada opção e feedback com tempo decorrido enquanto a ação roda
- **Manutenção guiada da estação** para computadores antigos: mede antes/depois, propõe itens **seguro / revisar / não mexer**, seleção item a item com caixas `[x]`, confirmação final, log por item e resumo detalhado para colar no GLPI
- **Proteções de frota corporativa**: componentes protegidos nunca viram candidatos, pastas estruturais/perfil/AppData/Windows não são excluíveis diretamente, Windows 7 é só detectado com recomendação de atualização/troca e a limpeza do Component Store usa DISM oficial sem `/ResetBase`
- **Operações de suporte** pelo menu: limpeza segura, flush de DNS, reset do spooler e limpeza de drivers órfãos de impressão
- **Relatórios offline** em HTML standalone, JSON versionado e resumo para chamado, prontos para anexar ou colar no GLPI
- **Modo `--sanitize`** para mascarar hostname, IPs internos e caminhos de usuário (privacidade/LGPD)
- **Execução portátil** via pasta de rede (SMB), sem instalar Python em cada estação, com sincronização automática dos relatórios para o dashboard

### Backend e dashboard

- Ingestão idempotente de relatórios, importação manual de JSON offline e documentação OpenAPI em `/api/docs`
- Analytics: KPIs, Pareto de falhas recorrentes, tendência temporal e estações em atenção
- Histórico filtrável de diagnósticos, detalhe técnico da estação e botão **"Copiar para Chamado"**
- Gestão de unidades/setores e emissão/revogação de API Keys (perfil `admin`)
- Tema claro/escuro persistente

## 🛠️ Tecnologias

| Agente | Backend | Frontend |
|---|---|---|
| Python 3.12+ | Node.js + Express | React 19 + TypeScript |
| CLI `jareiniciou` | PostgreSQL (`pg`) + Zod | Vite + Recharts |
| Relatórios HTML/JSON | JWT + RBAC · `X-API-Key` | Tema claro/escuro |

### Arquitetura

```text
Estação Windows (Python CLI) ──▶ report.html (anexo offline em chamados)
                             └──▶ report.json ──(HTTPS + X-API-Key ou Importação Manual)──▶ API Node.js + PostgreSQL ──▶ Dashboard React + TS
```

### Módulos

1. **`agent/` (Python 3.12+):**
   - Diagnóstico com cálculo determinístico de **Health Score (0–100)**, menu inicial navegável, manutenção guiada com score próprio e operações de suporte acionáveis pelo menu do agente.
   - Verificações: Uptime, CPU, RAM, Espaço em Disco, Interfaces/Gateway/DNS, Ping ICMP, Portas TCP configuráveis, Status do **Print Spooler**, Filas de Impressoras, Serviços Críticos, Top Processos por RAM (sem ler linha de comando) e agregação de Eventos Críticos do Windows (24h).
   - Modo `--sanitize` para mascarar hostname (hash determinístico), IPs internos e caminhos de usuário (`C:\Users\<USER>`), atendendo boas práticas de privacidade/LGPD.
   - Gera `report.html` standalone (XSS-safe com `html.escape`) e `report.json` versionado (`schema_version: "1.0.0"`).

2. **`backend/` (Node.js + Express + PostgreSQL + Zod):**
   - Validação estrita de contratos com `zod` e SQL parametrizado via `pg`.
   - Autenticação separada: **JWT** (`bcryptjs` + RBAC `admin`/`technician`) para o dashboard e **`X-API-Key`** (armazenada com hash SHA-256 + `timingSafeEqual`) para uploads do agente.
   - Ingestão idempotente (`external_report_id` único), importação manual de JSON offline, analytics (KPIs, Pareto de falhas recorrentes, tendência temporal, estações em atenção) e documentação OpenAPI em `/api/docs`.

3. **`frontend/` (React 19 + TypeScript + Vite + Recharts):**
   - Tema Claro/Escuro persistente.
   - Visão Geral Operacional com gráficos de falhas mais frequentes e evolução de score.
   - Histórico filtrável de diagnósticos + modal para importar relatórios `.json` gerados offline.
   - Detalhe técnico da estação com histórico comparativo e botão **"Copiar para Chamado"**.
   - Gestão de Unidades/Setores e emissão/revogação de API Keys (perfil `admin`).

## 🖥️ Demonstração

**Visão Geral Operacional** — KPIs, falhas mais frequentes, evolução do health score e estações que precisam de atenção.

![Visão Geral Operacional do JaReiniciou](docs/images/dashboard-visao-geral.png)

**Histórico de Diagnósticos** — relatórios enviados pelas estações, com filtros.

![Histórico de Diagnósticos](docs/images/historico-diagnosticos.png)

**Detalhe da Estação** — diagnóstico completo, com botão **"Copiar para Chamado"** para colar no GLPI.

![Detalhe da Estação](docs/images/detalhe-estacao.png)

**Relatório Offline do Agente** — HTML standalone gerado na própria estação, para anexar em chamados.

![Relatório Offline do Agente](docs/images/relatorio-agente.png)

**Login (modo demo)**

![Login em modo demo](docs/images/login-demo.png)

**Dashboard no celular**

<img src="docs/images/dashboard-mobile-graficos.png" width="360" alt="Dashboard do JaReiniciou no celular" />

---

## 🚀 Como rodar

### Opção 1: Docker Compose (Tudo em Containers)
```bash
docker compose up --build
```
- Frontend: `http://localhost:8080`
- Backend API + Swagger: `http://localhost:4000/api/docs`

Para popular os dados fictícios de demonstração no container do backend:
```bash
docker compose exec backend npm run seed:demo
```

### Opção 2: Desenvolvimento Local

#### 1. Banco e Backend (`backend/`)
```bash
cd backend
cp .env.example .env
npm install
npm run migrate
npm run seed:demo
npm run dev
```

#### 2. Dashboard Web (`frontend/`)
```bash
cd frontend
cp .env.example .env
npm install
npm run dev
```
Acesse `http://localhost:5173`. Quando `VITE_DEMO_MODE=true`, a tela de login exibe o botão **Preencher credenciais Demo**.

#### 3. Agente Diagnóstico (`agent/`)
```bash
cd agent
python -m venv .venv
.\.venv\Scripts\activate
pip install -e .
cp jareiniciou.config.example.json jareiniciou.config.json

# Execução offline (gera JSON + HTML em ./output)
jareiniciou run --unit RECEP-01 --sanitize

# Execução com envio direto para a API
jareiniciou run --unit RECEP-01 --upload --server http://localhost:4000 --api-key SUA_CHAVE

# Menu inicial navegável (diagnóstico, manutenção guiada e correções rápidas)
jareiniciou

# Manutenção guiada: só medir/propor, sem executar
jareiniciou revitalize --dry-run --sanitize

# Manutenção guiada: escolher itens aprovados com caixas [x]
jareiniciou revitalize --sanitize
```

#### 4. Uso via Pasta de Rede (SMB / Executável Portátil Windows)
Para rodar nas estações sem precisar instalar Python em cada computador:
1. Gere o executável único (`agent/dist/jareiniciou.exe`):
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\agent\scripts\build_exe.ps1
   ```
2. Copie para a pasta de rede somente leitura da equipe de TI:
   - `agent/dist/jareiniciou.exe`
   - `jareiniciou.config.json` (criado localmente a partir de `jareiniciou.config.example.json`)
   - `agent/scripts/Executar_JaReiniciou.example.bat` (renomeado para `Executar_JaReiniciou.bat`)
3. Ao dar dois cliques em `Executar_JaReiniciou.bat` na estação atendida, o script usa `%~dp0` (compatível com caminhos UNC `\\SERVIDOR\...`), solicita o código exclusivo da estação e grava o `.json` e `.html` organizados por subpastas de unidade em `Relatorios\` (com fallback para `%TEMP%\JaReiniciou`).

#### 5. Sincronização Automática (`Relatorios\` → Dashboard)
Para enviar automaticamente os relatórios salvos na pasta de rede para o Dashboard (sem duplicar coletas já enviadas):
```powershell
jareiniciou sync --source-dir "\\SERVIDOR\TI\JaReiniciou\Relatorios" --server http://localhost:4000 --api-key SUA_CHAVE --state-file "$env:LOCALAPPDATA\JaReiniciou\sync_state.json"
```
Você também pode agendar [Sync_Relatorios.example.ps1](agent/scripts/Sync_Relatorios.example.ps1) no **Agendador de Tarefas do Windows** usando a variável `JAREINICIOU_API_KEY`.

---

## 📁 Estrutura do projeto

```text
JaReiniciou/
├── agent/       # Agente CLI em Python (diagnóstico + operações)
├── backend/     # API REST Node.js + Express + PostgreSQL
├── frontend/    # Dashboard React + TypeScript
└── docs/images/ # Capturas do dashboard e do relatório
```

## 🔌 API

- Documentação OpenAPI/Swagger em `/api/docs` (local: `http://localhost:4000/api/docs`)
- Autenticação do dashboard via **JWT** com RBAC (`admin`/`technician`)
- Upload de relatórios do agente via **`X-API-Key`** (hash SHA-256 + `timingSafeEqual`)
- Ingestão idempotente por `external_report_id` e importação manual de JSON offline

## 🧪 Testes
```bash
# Agente Python
cd agent && pytest -v

# Backend API (requer PostgreSQL configurado em TEST_DATABASE_URL)
cd backend && npm run lint && npm test

# Frontend
cd frontend && npm run lint && npm test && npm run build
```

## 🔒 Segurança
- Nenhum comando externo no agente usa `shell=True`; entradas do arquivo de configuração são validadas por regex e limites numéricos.
- Todos os textos exibidos no relatório HTML offline passam por `html.escape`.
- Nenhuma linha de comando de processos ou conteúdo bruto de Event Log é coletada.
- Na manutenção guiada, nada vem pré-marcado; itens “revisar” não são marcados em massa, itens “não mexer” não são selecionáveis e toda execução passa por confirmação final com log por item.
- Todos os exemplos e dados de `seed:demo` utilizam estações e unidades fictícias.

---

## 📝 Licença

Este projeto está sob a licença MIT. Veja o arquivo [LICENSE](LICENSE) para detalhes.

## 👨‍💻 Autor

Desenvolvido por **LuizGSN** — Suporte Técnico & Desenvolvimento Full Stack.

[Portfólio](https://portfolio-luizgsn.vercel.app) · [GitHub](https://github.com/LuizGSN) · [LinkedIn](https://www.linkedin.com/in/luizgsn/)
