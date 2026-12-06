# Gerador Nextec

## 2.4.5, correção no servidor (sem mudar o pacote)

Build que não vai mais terminar sai como falha em todo lugar. Só o servidor muda; o instalador continua 2.4.5.

- **Antes:** se o GitHub não respondia sobre o build (por exemplo, com o token vencido), o item ficava "Gerando" para sempre no painel, sem o botão Excluir e fora do "Limpar falhas", embora o servidor já o contasse como falha e aceitasse excluir. O `/api/status` seguia `in_progress` e a página de espera nunca parava.
- **Agora:** uma regra única (`_effective_status`) vale para a lista, o detalhe, o `/api/status` e a tela de status. Passadas 12 horas sem terminar (o GitHub encerra qualquer job hospedado em 6 h), o status vira `timed_out`, com a etapa "Geração interrompida", salvo quando o instalador já chegou ao servidor (aí sai pronto, ou incompleto se faltar arquivo, o "Limpar falhas" não o apaga mais e a exportação para Atualizações o aceita); item com erro de envio vira `submission_failed` e envio sem identificador do run (`submission_unknown`) também para a página de espera, sem consultar o GitHub; linha sem data de criação conta como parada. O painel já mostra esses status como "Falhou", com Excluir e Tentar de novo. Build recente continua "Gerando" e status final não muda.
- **Prova:** `rdgenerator/test_item_parado.py` (21 testes; 15 falham no código anterior, os outros protegem a fronteira de 12 h e os status finais).
- **Depois do merge:** publicar a imagem do gerador. O item preso some com Excluir ou "Limpar falhas".

## 2.4.5

Acesso ao GitHub cadastrado no painel, sem entrar no Portainer e sem token para renovar.

- **Antes:** o token que dispara os builds só existia na stack (`GHBEARER`, no Portainer `GERADOR_GH_TOKEN`). Vencido, o gerador parava com "O token do GitHub é inválido ou expirou" e a tela mandava atualizar a variável na stack.
- **Agora:** o administrador cadastra no painel (Gerar cliente > Acesso ao GitHub, painel 2.12.10, patches 0056 e 0057 da API) um **App do GitHub** (recomendado: o painel gera um token `ghs_` de 1 hora a cada geração, então nada vence) ou um token pessoal, que fica como reserva. O gerador busca o token no painel a cada geração (`GET {NX_PANEL_INTERNAL_URL}/api/nextec/gen/github-token`, cabeçalho `X-Nextec-Gen-Secret` com o `SH_SECRET`, 3 s, sem seguir redirecionamento) e, sem token no painel (404) ou com o painel fora, usa `GHBEARER`. Iniciar uma geração não usa cache, então o token novo vale na hora; o andamento usa cache de 60 s. Token com formato inválido vindo do painel é ignorado; o formato `ghs_` do App é aceito. O token não vai para log, banco nem resposta.
- A mensagem do erro 401 e o aviso de configuração passam a apontar para o painel.
- **Revisão dos PRs #66 e #137:** o token é tratado como opaco (só letras, números, `_`, `.` e `-`, de 20 a 4096 caracteres), porque o GitHub passou a emitir o token do App como `ghs_APPID_JWT`, com pontos e cerca de 520 caracteres. Se o GitHub recusar o token no disparo (401), o gerador pede ao painel um token renovado (`?refresh=1`) e tenta uma única vez de novo; se o painel devolver o mesmo, usa o da stack. O gerador espera o painel até 15 s, porque o painel pode levar até 10 s para obter o token do App.
- **Prova:** `rdgenerator/test_token_painel.py` (13 testes; os de formato, nova tentativa e prazo falham no código anterior).
- **Depois do merge:** publicar a imagem do gerador e o painel 2.12.10; criar o App do GitHub e cadastrar no painel.

## 2.4.4

Pedido de conexão: o "Aceitar" passa a aparecer na primeira tentativa. Ctrl+V cola a senha na tela de login, de bloqueio e do UAC.

Pedido de conexão:

- **Causa:** quando a máquina pede confirmação, o serviço do app abre a janela de conexão (`--cm`) e esperava por ela só cerca de 6 s (20 tentativas de 0,3 s). Na primeira conexão do dia a janela demora mais (app sem assinatura inspecionado pelo antivírus, máquina lenta) e o pedido se perdia. Pior: com o painel Nextec o app se considera "Pro" (o painel responde `SYSINFO_UPDATED`) e, nesse modo, o RustDesk 1.5.0 descarta o erro (`!is_pro()` em `try_start_cm_ipc`). O técnico ficava esperando sem aviso; na segunda tentativa a janela já estava aberta e o "Aceitar" aparecia.
- **Correção:** patch novo no cliente RustDesk 1.5.0 (`.github/patches/cmStartWait.diff`, só em `src/server/connection.rs`): espera a janela por até cerca de 60 s (200 tentativas) e não descarta mais o erro no modo "Pro": a conexão que espera o "Aceitar" é encerrada com erro (o técnico vê e tenta de novo). Se a janela nem chegou a abrir, a sessão já liberada por senha segue sem ela, como antes; a queda do canal já aberto, de que dependem os arquivos, encerra a conexão como no RustDesk original (revisão do PR #65). Aplicado em `generator-windows.yml` e `sh-generator-windows.yml` por `.github/scripts/apply-cm-start-wait.ps1`; fora do 1.5.0 o build segue sem o patch e emite aviso.
- **Prova:** workflow `cm-start-wait.yml` (`.github/scripts/test-cm-start-wait.sh`): `git apply --check` no RustDesk 1.5.0, confere que as três causas existem no original e somem depois do patch, sintaxe pelo `rustfmt` e falha ao reaplicar.
- **Limites, não validados em máquina real:** o RustDesk completo não foi compilado com o patch neste PR (o build do gerador compila). A janela de aceite precisa ser conferida numa máquina com "Aceitar com confirmação".
- **Depois do merge:** gerar o MSI de novo, publicar em Atualizações (piloto primeiro) e testar a primeira conexão do dia numa máquina que pede confirmação.

Ctrl+V cola a senha na tela de login, de bloqueio e do UAC.

- **Causa:** nessas telas (área de trabalho segura do Windows) a área de transferência sincronizada não chega ao campo de senha. Só o botão "Colar área de transferência" da barra superior funcionava, porque ele digita o texto.
- **Correção:** patch novo no cliente RustDesk 1.5.0 (`.github/patches/nextec_colar.rs` e `colarDigitando.diff`, só em `src/lib.rs` e `src/server/connection.rs`, código só de Windows). A máquina remota guarda o último texto que o técnico mandou pela área de transferência nesta conexão; ao receber Ctrl+V com a tela de login, de bloqueio ou do UAC ativa, solta o Ctrl e digita esse texto, como o botão. Fora dessas telas o Ctrl+V segue normal. Aplicado por `.github/scripts/apply-colar-digitando.ps1`.
- **Limites de segurança:** só texto de 1 a 256 caracteres, sem quebra de linha nem caractere de controle (um Enter sozinho enviaria o formulário); Ctrl+Shift+V, Ctrl+Alt+V e afins não são tratados; respeita a permissão de teclado e a de área de transferência da sessão, conferida ao receber o texto e de novo na hora de colar (desligar a área de transferência apaga o texto guardado, revisão do PR #65); o texto fica só na memória da conexão e nunca vai para log.
- **Prova:** workflow `colar-digitando.yml` (`.github/scripts/test-colar-digitando.sh`): 16 testes do módulo com Rust 1.75 (o de regressão é `ctrl_v_na_tela_protegida_digita_o_texto`), `git apply --check` no RustDesk 1.5.0 puro e junto dos outros patches, sintaxe pelo `rustfmt` e falha ao reaplicar.
- **Limites, não validados em máquina real:** o código ligado em `connection.rs` só compila no build Windows do gerador. Depois de digitar, o Ctrl fica solto na máquina remota até o técnico soltar e apertar de novo. A detecção da tela usa as mesmas funções do RustDesk (`desktop_changed`, `is_prelogin`, `is_locked`, `is_logon_ui`).
- **Depois do merge:** no mesmo piloto, bloquear a máquina (Win+L), copiar a senha no computador do técnico e apertar Ctrl+V no campo de senha; repetir num pedido do UAC e conferir que o Ctrl+V comum continua colando no Bloco de Notas.

## 2.4.3

Área de transferência: o Nextec-Connect deixa de regravar várias vezes cada cópia local (cada regravação virava uma entrada nova no Win+V).

- **Causa:** com a sincronização ligada em uma sessão, cada cópia local (imagem ou texto) era seguida de 3 a 5 mensagens `clipboard updated on client`: o host devolve o conteúdo que acabou de receber e o cliente regrava cada devolução. A guarda por marcador de dono (`dyn.com.rustdesk.owner`) do RustDesk 1.5.0 não impedia esse eco. Medido em 18/11/2026 com monitor de `GetClipboardSequenceNumber` e os logs do app.
- **Correção:** patch novo no cliente RustDesk 1.5.0 (`.github/patches/nextec_clipboard_dedup.rs` e `clipboardDedup.diff`, ligados só em `src/lib.rs` e `src/clipboard.rs`). O cliente guarda a assinatura (hash) do último conteúdo enviado e do último aplicado, ignorando só o marcador de dono (formatos como `XML Spreadsheet` entram na assinatura); se o host devolve a mesma assinatura em até 60 s, a gravação é ignorada; a checagem e o registro ficam dentro do lock da área de transferência, em volta da gravação: entregas iguais são serializadas e, se a gravação for recusada pelo Windows, nada é registrado e a entrega seguinte é tentada (log `debug`: `clipboard update on client ignored, same content as the last one`). Aplicado nos workflows `generator-windows.yml` e `sh-generator-windows.yml`; o x86 (Sciter) não foi alterado.
- **Fora do 1.5.0:** se o diff não aplicar em outra versão ou no master, o build segue sem o patch e emite aviso (`::warning::`); no 1.5.0 um diff quebrado derruba o build.
- **Prova:** workflow `clipboard-dedup.yml` (`.github/scripts/test-clipboard-dedup.sh`) roda os testes do módulo com Rust 1.75 e `git apply --check` no RustDesk 1.5.0, e confere que o diff mexe só nos dois arquivos.
- **Limites, não validados em máquina real:** não se sabe se o eco devolvido pelo host tem o mesmo conteúdo byte a byte; se tiver variação, o resultado pode ser de 1 a 2 entradas no Win+V em vez de 1. O RustDesk completo não foi compilado com o patch (só o módulo é compilado no CI). Também passa pelo mesmo filtro a captura de tela do cliente copiada para a área de transferência (mesma função): a mesma imagem copiada duas vezes em 60 s sem outra cópia no meio só grava a primeira.
- **Depois do merge:** gerar o MSI de novo, instalar numa máquina e conferir o Win+V (uma cópia local deve gerar 1 a 2 entradas) e o log do app.

## 2.4.2

Convites de instalação: o código também é lido do link `/instalador/<código>`.

- **Causa:** o link entregue ao cliente é `/instalador/<código>` (patch 0042 do painel), mas o agente só reconhecia `/i/<código>` na marca de origem do arquivo (`HostUrl` e `ReferrerUrl`). Quem baixava pelo link entrava como Pendente, sem cliente. O comando PowerShell não era afetado (o código vai no nome do arquivo).
- **Correção:** scripts do agente sincronizados com o painel (`Sou-Nextec/rustdesk-api-web@5ef6dcd`, versão 2.12.7): o coordenador lê o código de `/instalador/<código>` e de `/i/<código>`. `test-convite-agente.ps1` cobre os dois endereços.
- **Depois do merge:** gerar o MSI de novo, publicar em Atualizações e criar convites novos.

## 2.4.1

Convites de instalação: a máquina volta a entrar direto no cliente escolhido.

- **Causa:** o painel 2.12 (patch 0048) passou a servir o MSI do convite com nome fixo (`nextec-acesso-<versão>.msi`), sem o código, e o agente do painel passou a ler o código da marca de origem do arquivo (`Zone.Identifier`: `HostUrl` e `ReferrerUrl` com `/i/<código>/baixar`). O gerador continuou com a cópia do agente do painel 2.11.44, que só procura o código no nome do arquivo. Sem código, o `convite.json` não era gravado e toda máquina instalada por convite entrava como Pendente, sem cliente.
- **Correção:** scripts do agente sincronizados com o painel (`Sou-Nextec/rustdesk-api-web@486b0b5`): o coordenador lê o código da marca de origem (e ainda do nome, para MSIs antigos) e o provisionador guarda o resultado do convite (`convite-resultado.json`, com o código) para conflito e recusa. A espera de 6 h depois de uma recusa vale só para o mesmo convite: reinstalar com um convite novo tenta na hora.
- **Depois do merge:** gerar o MSI de novo, publicar em Atualizações e criar convites novos (o convite fica preso à versão publicada quando foi criado).

## 2.4.0

- **Nome nos atalhos:** novo campo opcional "Nome nos atalhos" na área principal. Define como o app aparece no menu Iniciar, na pesquisa do Windows e na área de trabalho (ex.: `Suporte Nextec` ou `Nextec Connect`, com espaço e acento), separado do nome do aplicativo, que continua com hífen para o executável, a pasta, o protocolo e o instalador do RustDesk. Vazio mantém o comportamento anterior (atalho com o nome do aplicativo).
- **Como funciona:** o `build-msi.ps1` troca só as strings `SC_*` do arquivo de idioma do MSI (atalho do app, descrição, bandeja e "Desinstalar"); o nome técnico (`Product`, serviço, Adicionar ou remover programas) não muda. O EXE instalador embute o mesmo MSI. Aceita letras e números (com acento), espaço, ponto, hífen e sublinhado, até 40 caracteres, sem terminar em espaço ou ponto; a regra é a mesma no formulário (ao digitar), no servidor e no build.
- **Provas:** `test-msi-build.ps1` cobre troca, acento, nomes inválidos recusados sem tocar em arquivo e ausência do campo. O CI com o MSI real lê a tabela `Shortcut` do MSI gerado e exige "Suporte Nextec" nos atalhos do menu Iniciar e da área de trabalho.
- **Atualizar por cima:** o MSI mantém o mesmo UpgradeCode (derivado do nome técnico), então a instalação por cima troca os atalhos. Máquinas que nunca reportaram atualização precisam de uma instalação manual desta versão uma vez.

## 2.3.11

Convites de instalação: o MSI passa o próprio caminho ao agente.

- **`Nextec.RegisterCoordinator`** agora envia `-Origem "[OriginalDatabase]"` ao coordenador. Quando o MSI foi baixado de um link `/i/<código>` do painel (nome `<app>-<CÓDIGO>.msi`), o agente lê o código do nome do arquivo e, depois de inscrito, a máquina entra direto no cliente do convite. MSI sem código no nome (ou renomeado) segue como antes: a máquina entra como Pendente.
- Scripts do agente sincronizados com o painel (`rustdesk-api-web#115`, painel 2.11.44).

## 2.3.10

- **Sem barra de rolagem dentro do painel:** o gerador embutido informava a altura só pelo `body`, e a margem de 12 px do topo do formulário escapa do `body` para o `html`. O iframe ficava 12 px menor que o conteúdo e mostrava uma rolagem interna ao lado da rolagem da página. A altura informada passa a ser a do `html`.

## 2.3.9

Acabamento da tela Gerar cliente (itens P3). Só interface; nenhum script do agente mudou.

- **Plataforma sem quebra de linha:** o botão diz "Windows" (cabia mal em 390 px) e a dica informa que é de 64 bits. O valor enviado não mudou.
- **Alterar configurações remotamente** explica por que vem desmarcado.
- **Desenvolvimento (nightly)** vai para o fim da lista de versões-base, com "pode falhar" no rótulo. O valor `master` e a versão padrão (1.5.0) não mudaram, então modelos salvos seguem válidos.

## 2.3.8

Refino da tela Gerar cliente, itens P2 (hierarquia e fluxo). Só interface e validação; nenhum script do agente mudou.

- **Modelos sem ruído:** o topo tem só "Começar de um modelo", que carrega ao escolher. "Salvar como modelo" e "Excluir modelo" ficam perto do botão Gerar (Excluir só aparece com um modelo escolhido).
- **Sem janelas nativas:** nome do modelo, exclusão e erros de importação JSON usam confirmação e mensagens na própria tela (`prompt`, `confirm` e `alert` saíram; no iframe do painel eles ficavam fora de vista ou eram bloqueados). Escape cancela e o foco volta ao botão.
- **Nome do aplicativo acompanha o instalador** até a pessoa editar o dele (e volta a acompanhar se ficarem iguais).
- **Cliente específico exige o cliente:** "Destinado a" e "Cliente" ficam lado a lado e o campo vira obrigatório nesse perfil, no formulário e no servidor (API incluída).
- **Versão do pacote** deixa de ser um campo com rótulo e vira um selo na nota do botão Gerar (o valor segue sendo o do gerador).
- **Menos repetição:** o bloco "Sobre nomes, versões e acesso" sai; a conta que gera aparece na nota do botão.
- **Importar JSON:** escolher o mesmo arquivo duas vezes funciona e a importação não se repete (o evento era registrado a cada clique); o seletor de modelos não entra mais no JSON exportado; o aviso de valores incompatíveis usa o estilo de erro do tema.

## 2.3.7

Refino da tela Gerar cliente (itens P1 da análise de UX/UI). Só interface e validação; nenhum script do agente mudou.

- **Inscrição desativada deixa de parecer sucesso:** quando o gerador não consegue a credencial de inscrição, a caixa vira alerta ("Atenção: confira antes de gerar"), o botão Gerar fica desligado e só libera depois de marcar a confirmação de gerar mesmo assim. Sem aviso, nada muda. Chave pública ausente com servidor configurado também vira alerta.
- **Cabeçalho legível no modo escuro do sistema:** fora do painel ("Abrir em outra aba"), o título branco ficava sobre fundo claro; agora usa a superfície escura, como o tema escuro do painel.
- **Nomes sem pegadinha:** Nome do instalador e do aplicativo vêm preenchidos com `Nextec-Connect` (valor real, não placeholder; os exemplos agora dizem "Ex.:"). Em Tentar de novo de item antigo sem o nome do aplicativo, o campo fica vazio para conferir. O nome do aplicativo é validado enquanto digita (espaço, acento e símbolos), com a mesma regra do servidor, e o envio é barrado com foco no campo.
- **Servidor só com o que é do servidor:** Endereço dos links e Endereço das atualizações saem do bloco "Servidor Nextec" para "Endereços do aplicativo", com texto que diz se estão fixados ou opcionais.
- **Modelos salvos:** a confirmação de inscrição não entra no modelo (checkbox sem nome é ignorado).

## 2.3.6

A versão do instalador gerado passa a ser a versão do gerador (`rdgenerator/VERSION`), para saber exatamente qual gerador e qual conjunto de scripts do agente estão dentro do pacote.

- **Fonte única da versão:** o formulário não pede mais a versão do pacote (mostra a do gerador). O campo segue aceito por compatibilidade com API e modelos salvos, mas o servidor ignora o valor enviado e grava a do gerador (antes um 2.0.9 manual ficava no instalador mesmo com o agente novo dentro).
- **Onde a versão entra:** ProductVersion do MSI (`X.Y.Z.0`, limites 255.255.65535 validados), `Version` da DEB, `nextec-marker.json` (`package_version`, `generator_version` e `agent_hash`, hash do conjunto de scripts calculado de `FONTE-AGENTE.json`), registro `HKLM\SOFTWARE\Nextec\Agente` (`Version`, `GeneratorVersion`, `AgentHash`; `Acesso\Versao` segue como antes), itens gerados e pedido de importação para Atualizações. 2.3.x é maior que 2.0.x, então instalações antigas continuam atualizáveis.
- **Trava no CI:** `nextec/conteudo-pacote.lock` guarda versão e hash do conteúdo empacotado (scripts do agente Windows e Linux, `FONTE-AGENTE.json`, imagens MSI, `build-msi.ps1`, `install-msi-artwork.ps1`, `build-setup-exe.ps1`). `rdgenerator/test_pacote_versao.py` falha com "conteúdo do pacote mudou: suba a versão do gerador" se o conteúdo mudar sem subir `rdgenerator/VERSION`. Atualização: `python manage.py atualizar_lock_pacote`.
- **Workflows:** o build copia `FONTE-AGENTE.json` junto dos scripts para o `build-msi.ps1` identificar o conjunto; `Validar MSI Nextec` usa a versão do gerador em vez de 2.0.7.

## 2.3.5

Agente ressincronizado com o painel 2.11.24 (master 7dacd85, PRs #92 a #95), por `nextec/scripts/sincronizar-agente.py`, sem edição manual.

- **Scripts atualizados:** `Agente-Senha-Nextec.ps1` (estado honesto 0035, troca rápida e intervalo único 0036, `app_name` por máquina 0037, `client_settings_locked`), `Coordenar-Agente-Nextec.ps1` e `Provisionar-Agente-Nextec.ps1` (reinstalação sem beco, sondagem `probe`, reparo com a credencial existente). `Instalar-Nextec.ps1` e `Manifesto-Connect.ps1` não mudaram. `FONTE-AGENTE.json` e a proveniência apontam para o novo commit; MSI, EXE e DEB empacotam o conjunto com hash instalado = pacote = registro.
- **Sem `disable-settings` com o agente:** já garantido desde 2.3.4 (`test_settings_lock.py`); mantido.
- **Linux:** os arquivos Linux do rdgen não fazem parte da fonte única e seguem como estavam.

## 2.3.4

- **"Desativar configurações" não quebra mais a senha automática:** com o agente (`nx_agent` ligado), o gerador não grava mais `disable-settings`, que no RustDesk 1.5.0 faz `--password` e `--option` responderem "Settings are disabled!" (o agente registrava `password_apply_failed` a cada rodada e o painel ficava em "Aguardando a primeira troca"). No lugar, entram as opções `hide-general-settings`, `hide-security-settings`, `hide-network-settings`, `hide-server-settings`, `hide-proxy-settings`, `hide-websocket-settings`, `hide-remote-printer-settings` e `hide-stop-service`, que ocultam as mesmas abas na interface e também a aba Geral (que `disable-settings` deixava editável). Sem o agente (suporte avulso), nada muda. Clientes já instalados com essa opção precisam de um instalador novo instalado por cima.

## 2.3.3

Achados da revisão do PR #45 (instalador Windows). Os scripts do agente foram ressincronizados com o painel 2.11.17.

- **Painel do instalador também no registro:** além do `nextec-marker.json`, o MSI grava o valor `Painel` em `HKLM\SOFTWARE\Nextec\Agente` (só `https://dominio` válido, com ou sem chave de inscrição). O agente lê arquivo, depois registro, depois o padrão; o cadastro manual deixa de dar `invalid_panel` com painel personalizado.
- **Reinstalação por outro painel:** instalador sem inscrição de outro painel não herda a inscrição nem a credencial do painel anterior (host normalizado); a decisão vai para o `coordenador.log`, sem segredos. O `-UrlBase` do build é preservado pelo atualizador.
- **Tarefa de senha validada por inteiro** (SYSTEM, Highest, Windows PowerShell 5.1, `-File`, `-Executar`, repetição de até 5 minutos).
- **Teste de recuperação do 401 de verdade:** `test_agent_401_integration.ps1` (HttpListener local) faz o agente empacotado/instalado receber 401 três vezes seguidas, descartar a credencial e refazer o cadastro; 1 ou 2 respostas 401 não descartam. Roda em `test-msi-build.ps1` e em `test-msi-install.ps1`. Antes, a credencial morta da máquina suja caía por erro de leitura, não por 401.
- **Provisionador ressincronizado com o painel #90 (master 09990e5):** o pacote ainda levava o fluxo que comparava o pendente do painel anterior antes de descartar ou expirar e devolvia `identity_conflict` em 0 e 20 minutos. Agora o pendente de outro painel é descartado (`pending_other_panel`) e a inscrição chega ao self-enroll; o do mesmo painel fica e expira (`pending_expired`). Também entram a troca segura de agente antigo (`-SubstituirAgenteAntigo`) e o `-UrlBase` do atualizador preservado.
- **Regressão contra o payload instalado:** `test_provisionar_outro_painel_installed.ps1` roda o Provisionar empacotado/instalado (0 e 20 min, mesmo painel, 401 triplo) em `test-msi-build.ps1`, `test-msi-install.ps1` e no workflow `Validar MSI Nextec`; os dois testes de MSI conferem hash instalado = pacote = `FONTE-AGENTE.json`.

## 2.3.2

Estabilização do instalador Windows (Fase 1).

- **Scripts do agente atualizados e com fonte única:** os scripts que o MSI instala eram uma cópia da versão 2.11.4 do painel e não tinham as correções seguintes. Agora são cópias exatas de um commit do painel, feitas por `nextec/scripts/sincronizar-agente.py` e registradas em `nextec/atualizacao/FONTE-AGENTE.json`. O CI recusa PR com script alterado à mão ou diferente da origem.
- **Agente acha o serviço do RustDesk em máquina real** (correção do painel 2.11.16): o serviço roda como LocalSystem e grava em `ServiceProfiles\LocalService`; o agente procurava em `systemprofile` e nenhuma máquina se inscrevia.
- **O agente nunca desfaz a instalação do app:** as ações do MSI do atualizador e do coordenador passaram de `Return="check"` para `Return="ignore"`. Antes, qualquer falha de script (por exemplo, arquivo de agente antigo com outra permissão) fazia o MSI inteiro voltar atrás com erro 1603. A falha fica em `C:\ProgramData\Nextec\Acesso\coordenador.log`.
- **Painel inválido barrado no build:** só `https://dominio` em minúsculas, sem porta nem caminho (o formato que o agente aceita). Antes o build gerava um instalador que nunca se inscrevia.
- **Revisão do PR:** o painel do build (`https://dominio`) vai no `nextec-marker.json` (campo `painel`) e o coordenador o copia para a pasta de dados, então o agente acha o painel certo mesmo quando o instalador sai **sem** chave de inscrição; instalador sem `inscricao.json` não herda a de outro painel; scripts ressincronizados com o painel (credencial só aposentada depois de o servidor aceitar o cadastro novo, 401 seguidos, tarefa de senha validada por inteiro).
- **Achado pelo teste real, corrigido no painel 2.11.16:** o `rustdesk.exe` é um programa de janela e o PowerShell não espera nem captura a saída de um programa assim quando ela é atribuída (`$x = & exe`); a troca de senha rodava sem ninguém conferir o "Done!" e nunca era confirmada ao painel. O agente agora inicia o cliente com a saída redirecionada e espera de verdade.
- **Fixture do teste real com o nome `RustDesk`:** o binário oficial tem o nome compilado e `--password` só funciona quando o app instalado é o do próprio binário; com outro nome ele responde "Installation and administrative privileges required!". Nome livre continua coberto por `test-msi-build.ps1`.
- **Teste de instalação real agora prova o cadastro completo:** um painel falso em HTTPS (443, certificado confiado só no runner, `hosts` para 127.0.0.1) responde o protocolo real. O agente instalado, rodando como SYSTEM, precisa se inscrever (HTTP 200), gravar a credencial, registrar a tarefa de senha, propor a senha, aplicá-la no RustDesk (`--password`, "Done!") e confirmar; o teste confere o ID inscrito contra o `--get-id` do serviço.
- **Teste de instalação real com máquina "suja":** o CI instala o MSI num Windows Server 2022 que já tem um agente antigo (permissão herdada e credencial morta), confere que a instalação passa, que o arquivo antigo foi trocado, e roda o coordenador de verdade como SYSTEM contra o serviço RustDesk instalado: ele precisa achar o serviço, aposentar a credencial morta e tentar a inscrição.

## 2.3.1

- Trava de CI: `.github/scripts/verificar-integridade.mjs` barra CRLF em `.sh`, `.service`, `.timer`, Dockerfile e workflows e `.ps1` com acento sem BOM UTF-8; `.gitattributes` com LF para esses tipos. BOM adicionado a 5 `.ps1` que tinham acento sem ele. Sem mudança de comportamento do gerador.

## 2.3.0

- Nome do app livre: o agente (Coordenar/Provisionar/Agente-Senha, atualizador, registro) entra pelo flag `nx_agent` do build (ligado por padrão, desligado só no suporte avulso), não mais pelo sufixo do nome. Substitui a regra por sufixo do #40 em MSI, EXE e DEB.
- Marcador `nextec-marker.json` `{v,app,upgrade_code}` e registro `HKLM\SOFTWARE\Nextec\Agente` `{InstallDir,AppName}`.
- Linux: atualizador e coordenador descobrem o cliente sem nome fixo: marcador `nextec-marker.json`, serviço systemd (nome ou ExecStart) e varredura limitada; falha explícita com o que foi procurado, nunca ID vazio.
- Painel configurável: sem domínio fixo no MSI nem nos scripts Linux; vem do build (`enroll_panel`/`inscricao.json`), só https.
- A chave de inscrição automática (2.2.0) continua alimentando o `inscricao.json` e o marcador.


## 2.2.0

- A chave de inscrição agora é obtida automaticamente: a cada build o gerador a busca no painel pela rede interna (`http://rustdesk:21114/api/nextec/gen/enroll-key`, timeout de 3 s, segredo compartilhado `SH_SECRET`). Girar a chave no painel não exige mexer na stack nem no Portainer.
- `NX_ENROLL_KEY` virou override opcional, usado só quando a busca falha; `NX_PANEL_INTERNAL_URL` ajusta (ou, vazio, desliga) a busca. Nem a chave nem o segredo são gravados em banco, modelos ou logs.
- Requer o painel 2.11.8 (patch `0033-gen-enroll-key.patch`). Testes com painel falso: sucesso, rede falha, segredo errado, chave malformada e fallback.

## 2.1.0

- Scripts do agente ressincronizados com a master do painel (a81ec60, PR #77): Coordenar com `-ArquivoAutorizacao` para o `Ativar-Nextec-<ID>.cmd`; inclui a correção do Replace nulo (#73).

- Inscrição global: todo instalador (MSI, EXE e DEB) leva `inscricao.json` com `{"v":1,"painel","chave"}` para a máquina se inscrever sozinha no painel.
- A chave vem da variável `NX_ENROLL_KEY` do contêiner e viaja só no pacote cifrado do build; não é gravada em banco, modelos, exportações, logs nem erros.
- Sem `NX_ENROLL_KEY` o build continua e gera instalador sem `inscricao.json`, com aviso no formulário, na espera e na saída do build.
- No MSI/EXE o arquivo é o componente `Nextec.Enrollment`, fora dos scripts assinados (hashes preservados); no DEB do Nextec-Connect fica em `/usr/lib/nextec-connect/inscricao.json` (`root:root` 0600), a fonte que o coordenador Linux lê. Scripts do agente e coordenadores sincronizados com o painel (commit c061480) e teste integrado do POST self-enroll.

## 2.0.9

- Coordenador de ativação por máquina incorporado no MSI/EXE instalado e no DEB; cadastro inicial usa autorização de 15 minutos, sem credencial global no pacote.
- Tarefas SYSTEM e timers systemd de gerenciamento, reparo sem mudar identidade e remoção de tarefas na desinstalação verdadeira.
- Assinador local por duplo clique: chave cifrada, senha em memória por 15 minutos e conferência dos pacotes antes de assinar.
- Download autenticado do assistente e regressões de recuperação, chave sem cifra, encerramento abrupto e identidade.

## 2.0.8

- Gerencia logos separados para tema claro e escuro e inclui ambos nos builds Windows e Linux; o cliente alterna a arte conforme o tema.
- Adiciona um assistente local de assinatura que lê a versão do MSI e incrementa a sequência sem enviar a chave privada ao navegador, servidor ou CI.


O número nesta página acompanha a experiência do gerador (layout, organização e recursos próprios da Nextec). Ele é independente da versão-base do RustDesk escolhida em cada build e da versão publicada pelo painel para atualização dos clientes.

## 2.0.7

- Histórico persistente de gerações, com versões, perfil, carteira, autoria e erros de submissão sem guardar segredos.
- Exportação interna autenticada do MSI para Atualizações do painel.
- EXE com escolha entre execução avulsa sem instalação e instalação pelo MSI; elevação somente ao instalar.
- Versão do pacote independente da base RustDesk, propagada ao MSI e ao atualizador.
- Corrige a duração do atraso da tarefa agendada (ISO-8601) e adiciona instalação/repair reais ao teste Windows Server 2022.

## 2.0.6

- Incorpora o gerador ao painel na mesma origem, acompanhando o tema e a altura do conteúdo.
- Mostra o percentual das etapas reais do Actions e identifica a etapa que falhou. Downloads dependem dos arquivos recebidos.
- Aceita o patch Flutter já aplicado ao SDK restaurado do cache, sem ocultar incompatibilidades.
- Corrige a substituição do nome e os argumentos do compilador no instalador EXE; testa a compilação real e a integridade do MSI incorporado.
- Corrige o aviso de macOS nas gerações Windows e Linux e adiciona testes de regressão.

## 2.0.4

- Alinha cores, superfícies, tipografia, campos e estados de foco ao sistema visual do painel remoto; melhora a seleção de plataforma por teclado e telas menores.

## 2.0.5

- Corrige a largura e o espaçamento dos campos nos cartões e melhora o layout responsivo.
- Evita exibir o seletor nativo de plataforma duplicado mantendo o valor enviado pelo formulário.
- Adiciona o favicon Nextec às telas do gerador e de identidade visual.

## 2.0.3

- Permite enviar as duas artes do MSI (lateral de 493 × 312 px e faixa de 493 × 58 px) na aba Identidade visual. O gerador converte PNG ou BMP validado para BMP e o build usa essas imagens nas próximas gerações.
- Mantém a publicação da atualização pelo painel e a instalação automática dentro do EXE/MSI pendentes de um fluxo de assinatura, distribuição e migração comprovado em Windows.

## 2.0.2

- Corrige servidor de ID e API nos clientes de entrada gerados com permissões padrão.
- Aproxima o gerador das cores do painel remoto e reorganiza os campos para telas menores.
- Permite salvar modelos de configuração por usuário no banco do gerador, sem credenciais, imagens ou ajustes manuais; importação e exportação JSON continuam disponíveis.
- Explica os nomes do pacote e do aplicativo, o tema escuro e a geração de uma plataforma por vez.
- Mostra se a chave pública foi carregada do servidor e permite conferi-la no formulário.

## 2.0.1

- Gerador em português e identidade visual Nextec, com navegação clara entre geração e imagens.
- Aba persistente para ícone, logo e tela de privacidade.
- Telas de espera, sucesso e erro traduzidas para português.
- Chave pública e servidor continuam preenchidos pelo ambiente de implantação.

