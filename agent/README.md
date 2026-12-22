# JáReiniciou? Agent

Coletor CLI em Python para diagnóstico rápido de estações Windows, com
operações de suporte aprovadas pelo técnico.

Consulte o [README principal](../README.md) para instruções completas de uso, configuração e segurança.

## Menu inicial

Rodando só `jareiniciou` em um terminal interativo, abre o menu inicial em
português — sem precisar decorar subcomandos. Navegue com **↑/↓** (ou
**J/K**); a linha atual fica com marcador `>`, **fundo branco e letra
preta**. **Enter** ou o atalho numérico **1–6** seleciona, mas **toda**
opção pede confirmação antes — `Deseja executar <opção>? [s/N]` (para sair,
`Deseja sair? [s/N]`). Só `s`/`sim`/`y`/`yes` executa; Enter, `N` ou Esc
cancela e volta ao menu sem executar. **Esc/Q** direto no menu sai sem
confirmação. Nada executa só por abrir o menu e, depois de cada ação, o
menu volta com o cursor onde estava:

```text
==============================================================================
  JaReiniciou? — Menu inicial
==============================================================================
  Diagnóstico
> 1  Diagnóstico da estação             checks completos e relatório
  Manutenção
  2  Manutenção guiada da estação       mede/propõe por risco; só aprovados
  Correções rápidas
  3  Limpeza segura                     temporários/caches, com confirmação
  4  Corrigir DNS                       flush e reteste
  5  Fila de impressão                  reiniciar o spooler
  6  Drivers de impressão órfãos        preview e confirmação
  Sair
  0  Sair                               voltar ao terminal
==============================================================================
  ↑/↓ ou J/K: navegar | Enter: escolher | 1–6: atalho | Esc/Q: sair
```

Ao confirmar, a opção mostra imediatamente que está rodando: spinner com
**tempo decorrido** (sem percentual inventado), que para e limpa a linha ao
terminar, em erro ou com Ctrl+C — nesse caso o menu volta, sem processo
órfão. O spinner **pausa** sempre que a ferramenta espera o técnico
(confirmações internas, seleção `[x]`, confirmação final), para nunca
animar por cima de uma pergunta. Na **Manutenção guiada da estação**, o
feedback aparece na coleta/análise (inclui a análise DISM, que pode demorar
— era isso que parecia travamento), na execução dos itens aprovados, na
nova medição e na geração dos relatórios.

Padrões do menu: relatórios em `output`, sem `--sanitize` e sem upload;
Manutenção guiada esperando até **2 minutos (120s)** pela análise DISM —
com spinner e tempo decorrido na tela — e abrindo direto
a seleção interativa `[x]` (nada pré-marcado, confirmação final antes de
executar — o modo só medir/propor continua disponível pelo subcomando
`revitalize --dry-run`); as opções 3 e 6 mantêm preview e confirmação
atuais. O `sync` não entra no menu (exige parâmetros/configuração), mas
continua como subcomando.

No PowerShell/Windows Terminal, o suporte a cores ANSI (VT) é habilitado
automaticamente quando necessário. Com `NO_COLOR` definido (ou `TERM=dumb`),
nenhum código ANSI é emitido: o menu volta para a seleção numérica textual
(digite o número e Enter; Enter sozinho não escolhe nada), a confirmação
continua valendo, o feedback vira linhas textuais de início/fim e a seleção
`[x]` volta para a seleção numérica (`1,2,3`, `seguro` ou Enter para
cancelar). Sem terminal interativo (script, pipe, automação), `jareiniciou`
sem comando não espera input: imprime a ajuda/orientação e retorna código
**2**. Para automação, use os subcomandos diretamente — todos continuam
funcionando:

```text
jareiniciou run                    # diagnóstico da estação
jareiniciou revitalize --dry-run   # manutenção guiada: só medir/propor
jareiniciou revitalize             # manutenção guiada: escolher itens [x]
jareiniciou clean                  # limpeza segura (preview + confirmação)
jareiniciou fix-dns                # corrigir DNS
jareiniciou fix-spooler            # corrigir fila de impressão
jareiniciou clean-print-drivers    # drivers de impressão órfãos
jareiniciou sync --source-dir <pasta>  # enviar relatórios offline
jareiniciou --help                 # ajuda completa
```

## Manutenção guiada da estação (máquinas antigas)

É o nome exibido no menu/interface para o módulo historicamente chamado
Revitalização: o comando continua `revitalize`, o pacote interno e os nomes
de relatório continuam os mesmos, para não quebrar automação nem arquivos
existentes.

Mede a estação, propõe melhorias separadas por risco (`seguro` / `revisar` /
`não mexer`), executa somente itens aprovados item a item, mede de novo e gera
relatórios locais HTML/JSON + resumo detalhado em texto para colar no GLPI.
É offline (não envia nada ao backend) e não altera o schema do diagnóstico.

```text
jareiniciou revitalize --dry-run            # só mede e propõe (nada executa)
jareiniciou revitalize                      # mede, propõe e pede aprovação item a item
jareiniciou revitalize --yes-safe           # executa só itens "seguro"
jareiniciou revitalize --out-dir output --unit <setor> --sanitize
jareiniciou revitalize --dry-run --skip-dism        # pula a analise DISM (lenta)
jareiniciou revitalize --dry-run --dism-timeout 60  # espera mais pelo DISM (padrao: 30s)
jareiniciou revitalize --dry-run --max-review-programs 0  # lista todos fora do padrao
```

No modo interativo (sem `--dry-run` e sem `--yes-safe`), o terminal mostra
somente itens executáveis com caixas `[ ]`/`[x]`. A linha atual fica com
marcador `>`, fundo branco e letra preta; itens marcados `[x]` que não são a
linha atual ficam em verde negrito, e o rótulo `SEGURO`/`REVISAR` mantém cor
própria — o risco é sempre legível pelo texto, nunca só pela cor. Ao mover ou
marcar, a lista redesenha no lugar, sem duplicar nem perder a posição.
**Setas** navegam,
**Espaço** marca/desmarca, **S** marca/desmarca somente os itens seguros,
**N** limpa a seleção, **Enter** confirma e **Esc/Q** cancela sem executar.
Nada vem pré-marcado; itens `revisar` nunca são marcados em massa. Depois do
Enter, o resumo dos marcados pede uma confirmação final `s/N` antes de
executar. Se stdin/stdout não forem um terminal interativo (ou a leitura de
teclas não estiver disponível), volta para a seleção numérica (`1,2,3`,
`seguro` ou Enter para cancelar), também com confirmação final.

O plano mostra os 15 maiores programas fora do padrão item a item e agrupa o
restante (item informativo, sem ação); protegidos e Office 2013 são agrupados
por família. O detalhe completo continua no JSON. A espera pela análise DISM
do Component Store depende da entrada: pelo **menu**, até **120s** com
spinner/tempo decorrido; pelo comando `revitalize`, o padrão continua **30s**
(configurável com `--dism-timeout`). Se estourar, vira nota no relatório e a
coleta segue sem travar.

Regras de segurança do módulo:

- Windows 7: apenas detecta e recomenda atualização/troca; nunca executa.
- Protegidos (nunca remover/desativar/limpar): Bitdefender, GLPI, Shift
  (incl. ShiftApp), Protheus (WebAgent/Web Agent), runtimes, drivers,
  componentes de segurança e componentes do Windows (Microsoft Edge,
  Edge WebView2 Runtime e Copilot). `hiberfil.sys`, `pagefile.sys` e
  `swapfile.sys` na raiz são arquivos de sistema: hibernação/paginação são
  decisão de política/configuração, nunca exclusão direta. Pastas
  estruturais também nunca são selecionáveis para exclusão: raiz da unidade,
  `C:\Users`, raiz do perfil, pastas conhecidas do perfil em si (Desktop,
  Documents, Downloads, Pictures, Videos, Music e AppData/raízes sensíveis),
  `C:\Windows` e áreas de programas. Apenas arquivos ou subpastas específicas
  dentro delas podem aparecer como `revisar`; o executor recusa a pasta
  estrutural mesmo se a seleção for forjada.
- Lista aprovada padrão: Office 2013 — incluindo componentes MUI/proofing e
  atualizações 2013, agrupados e sinalizados como fora de suporte, sem
  sugerir remoção —, TightVNC, Chrome e MicroSIP. Fora da lista = `revisar`.
  Padrões extras podem ser adicionados em `revitalization.protected_patterns`
  e `revitalization.approved_patterns` no JSON de configuração.
- Ponto de restauração é tentado antes da execução; se não for possível,
  itens aprovados pelo técnico podem executar, com a exceção registrada no
  log e no relatório.
- Desinstalação somente pelo desinstalador oficial, sem flags silenciosas
  adicionadas. DISM de limpeza somente como item `revisar` manual;
  `/ResetBase` é proibido.
- Coleta somente leitura (tamanhos e nomes de programas, nunca conteúdo de
  arquivos); `--sanitize` mascara hostname, IPs privados e caminhos de usuário.

A Lixeira é esvaziada somente na unidade do sistema medida, com verificação
antes/depois: se já estiver vazia (ou o PowerShell retornar erro/timeout mas
a verificação confirmar vazio), o item conclui com nota em vez de falso erro.
No resumo do GLPI, “fora do padrão” reflete o inventário final após a
execução; programas removidos aparecem em “Executado”, não como pendência.
