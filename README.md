 # Log Enrichment v5.8 Pro — versão executável para Windows

Ferramenta profissional para extração, análise forense e enriquecimento de endereços IP em logs de acesso e interceptação telemática, utilizando múltiplas fontes de inteligência (IP-API, VirusTotal, AbuseIPDB, Shodan). Esta versão já traz tudo de que precisa: **não é necessário instalar o Python nem nenhum outro programa**.

**Começo rápido:** extraia `LogEnrichment-5.8.zip` inteiro, abra `LogEnrichment.exe` e use o sistema no navegador, em <http://localhost:8501>. O passo a passo está em [Instalação](#instalacao).

| Arquivo desta pasta | O que é |
|---------------------|---------|
| `LogEnrichment-5.8.zip` | O programa |
| `LogEnrichment-5.8.zip.sha256` | Código para conferir se o ZIP é o original |
| `README.md` | Este documento |

**Neste documento:** [Descrição](#descricao) · [Dados sensíveis](#sensiveis) · [Funcionalidades](#funcionalidades) · [Instalação](#instalacao) · [Uso](#uso) · [Formatos de entrada](#formatos) · [Colunas de saída](#colunas) · [Configuração](#configuracao) · [Pastas e arquivos](#pastas) · [Solução de problemas](#problemas)

<a id="descricao"></a>

## 📋 Descrição

O **Log Enrichment** automatiza a análise de logs de acesso e interceptação telemática do WhatsApp. Extrai endereços IP de diversos formatos, consulta geolocalização e reputação em lotes de até 100 IPs e gera relatórios completos com gráficos, mapas, grafos interativos e resumo executivo.

O programa roda no seu computador e a tela abre no navegador. Os arquivos do caso não são enviados a nenhum servidor; o que sai para a internet está descrito a seguir.

<a id="sensiveis"></a>

## ⚠️ Alerta de Dados Sensíveis

> **Atenção:** esta ferramenta pode processar **endereços IP, portas lógicas, horários de conexão, localização aproximada, ASN/provedor e metadados correlatos** obtidos de registros de plataformas e serviços como **Google, WhatsApp, Meta, Discord, TikTok** e provedores de acesso. Em muitos contextos, esses dados podem ser **sensíveis, sigilosos ou juridicamente protegidos**.
>
> **Antes de processar dados reais:** verifique sua base legal, política institucional, cadeia de custódia e necessidade operacional. Sempre que possível, use ambiente controlado, minimize o conjunto enviado a terceiros e prefira o modo air-gapped quando a consulta externa não for indispensável.

**O que sai do computador:**

| Destino | O que recebe | Quando |
|---------|--------------|--------|
| **ip-api** | Os IPs públicos que não estão no cache. No plano gratuito, sem criptografia | Ao processar um arquivo |
| **VirusTotal, AbuseIPDB, Shodan** | Os IPs consultados | Só quando você clica para consultar, e com a chave cadastrada |
| **Google Maps** | O endereço digitado e a região do mapa. Nunca IP, alvo ou provedor | Só na página Google Maps, com a chave cadastrada |
| **Servidores dos fundos de mapa** | A região exibida | Ao abrir um mapa |
| **Tor Project** | Nada do caso: só se baixa a lista pública | Ao verificar ou atualizar a lista, se a guardada tiver mais de 6 horas |

O arquivo do caso, o nome do alvo e o laudo não são enviados a ninguém.

<a id="funcionalidades"></a>

## ✨ Funcionalidades

### Enriquecimento de Logs de Acesso
- **13 Formatos de Entrada**: Genérico, Meta Platforms, WhatsApp, Google, Preservation Google, **Google Aggregated Activities** (serviços e conexões), **Discord (PDF)**, **TikTok (PDF)**, CSV/Excel, **HTML WhatsApp** (records.html), **HTML Meta Platforms** (Facebook/Instagram), **HTML Google** (SubscriberInfo.html)
- **Detecção Automática de Formato**: Identifica o tipo de log automaticamente
- **Pré-visualização**: Visualize os IPs detectados antes de processar
- **Conferência de leitura**: A tela diz quantos registros o documento traz e quantos foram lidos. O que fica de fora aparece com o motivo e exemplos
- **Consulta em lotes**: Até 100 IPs por consulta, com barra de progresso em tempo real
- **Processamento Incremental** (opcional, desligado por padrão): Soma os novos registros a um resultado existente, sem repetir os que já estão lá
- **Cancelamento**: botão **Solicitar cancelamento**, em outra aba do navegador, interrompe entre um lote e outro
- **Filtro de IPs Privados**: IPs privados/reservados (10.x, 192.168.x, 127.x) não são enviados à consulta
- **Período identificado**: ☀️ Diurno / 🌙 Noturno
- **Normalização de Provedores**: Agrupa variantes (Claro S.A./NXT/Net → Claro; Vivo/Telefônica/GVT → Vivo)
- **Resultado anterior preservado**: um processamento novo grava em outro arquivo, sem sobrescrever o que já existe
- **Sessões salvas**: reabra o resultado de qualquer alvo sem processar de novo
- **Comparação A/B de períodos**: página dedicada em Análise (indicadores, diferenças, IPs que só aparecem em A ou B)

### Interceptação Telemática do WhatsApp
- **Processamento de ZIP com 15 dias**: Suporte ao formato oficial de interceptação (ZIP de ZIPs)
- **Upload de HTML único**: Processe um records.html individual
- **Message Log + Call Log**: Extrai dados de mensagens e chamadas
- **Colunas próprias**: FROM, Sender IP, Sender Port, type
- **Classificação por tipo**: message/text, message/voice, message/image, call/audio, call/video, etc.
- **Aviso do que não foi lido**: diz quais arquivos do ZIP ficaram sem leitura e, se o provedor mudar o nome das seções, lista as que o arquivo tem

### Dashboard de Estatísticas
- **Cards resumo**: Total de registros, IPs únicos, provedores, regiões, % proxy, % móvel
- **IP Mais Suspeito**: Destaque do IP com sinais de proxy/VPN
- **Provedor em destaque**: Gráfico do provedor e dos IPs mais recorrentes
- **Horários e Dias da Semana**: Séries de atividade por hora e por dia
- **Mix de Conexão**: Residencial, Móvel, Proxy/VPN e Hosting
- **Timeline de Atividade**: Série diária com foco em picos e janelas de silêncio
- **Mapa de Calor Temporal**: Hora × dia da semana para detectar padrão de uso
- **Top IPs Recorrentes**: Ranking dos IPs mais frequentes
- **Detecção de Anomalias**: Identifica IPs em localizações incomuns

### 🗺️ Mapa de Geolocalização

**Cinco modos de visualização:**
- **Marcadores**: Pontos com tamanho proporcional à frequência do IP e balão com os dados
- **Clusters**: Agrupamento por área com resumo de IPs e provedores por localidade
- **Heatmap**: Camada de calor com os pontos mais relevantes
- **Rota Temporal**: Linha cronológica entre localizações com início e fim destacados
- **Visão Investigativa**: Marcadores + rota + destaque para proxy/datacenter + locais base (casa 🏠 / trabalho 🏢)

**Seis estilos de mapa, nenhum exige chave:** OpenStreetMap · Ruas (Esri) · Satélite · Relevo · Claro · Escuro

**Controles interativos:**
- **Filtros**: período, provedor, cidade e tipo de conexão
- **Legenda dinâmica**: Contagem por categoria de infraestrutura no estado filtrado
- **Balões**: IP, provedor, AS, localização, data e classificação, com o aviso de que a posição é estimada a partir do IP e não indica endereço
- **Replay Temporal**: Os pontos surgem conforme o tempo avança, com controle de velocidade

**Google Maps (página própria, opcional):**
- Pesquisa o endereço do fato e mostra os IPs em volta dele, em mapa ou satélite, com a distância de cada um
- Exige chave do Google. O passo a passo para criar uma está em Configurações → Chaves de acesso, no cartão do Google Maps
- Vão para o Google o endereço digitado e a região do mapa exibida. IP, alvo e provedor não vão: cada ponto leva só um número, e a tabela da página diz de quem é
- O mapa só abre com clique. Mapas e endereços são contados por mês em cada computador, e a página para no `GOOGLE_MAPS_MONTHLY_LIMIT`. O que impede cobrança é o limite diário criado no Google Cloud (300 por dia em cada API)
- O endereço e as distâncias não vão para o laudo nem para a sessão salva: os termos do Google não permitem

**Classificação de Infraestrutura:**

O sistema classifica automaticamente cada IP com base no ASN e no provedor:

| Categoria | Cor no Mapa | Ícone | Descrição |
|-----------|-------------|-------|-----------|
| **Proxy / VPN / Tor** | 🔴 Vermelho | 🛡️ | Proxy indicado pela ip-api |
| **Datacenter / VPN** | 🟥 Vermelho suave | 🏢 | ASN de datacenter usado por VPNs (Datacamp, OVH, Hetzner, etc.) |
| **Cloud Pública** | 🟡 Âmbar | ☁️ | AWS, Google Cloud, Azure, Oracle, etc. |
| **Hospedagem** | 🟠 Laranja | 🖥️ | Hospedagem indicada pela ip-api |
| **Rede Móvel** | 🔵 Azul | 📱 | Rede móvel indicada pela ip-api |
| **Residencial** | 🟢 Verde | 🏠 | Conexão residencial/comercial padrão |
| **Não consultado** | ⚪ Cinza | ❔ | A consulta não teve resposta. **Não quer dizer que o IP seja residencial** |

A lista de termos traz 206 de datacenter/VPN (entre eles Datacamp, OVH, Hetzner, Leaseweb, DigitalOcean, Vultr, M247, Contabo, NordVPN, ExpressVPN e Mullvad) e 106 de nuvem pública (entre eles Amazon AWS, Google Cloud, Microsoft Azure, Oracle Cloud, Cloudflare e Akamai).

**5 abas de ferramentas abaixo do mapa:**

| Aba | Descrição |
|-----|-----------|
| **Exportar** | KML (Google Earth), KML animado, GeoJSON |
| **Geofencing** | Cerca geográfica com raio configurável e lista de IPs fora do perímetro |
| **Anomalias** | Saltos impossíveis (velocidade acima do limite) e locais base (residência/trabalho prováveis) |
| **Área** | Área de movimentação em km², raio máximo e mapa com o polígono |
| **Viagens** | Deslocamentos entre cidades, com rota, sequência e soma das distâncias |

### Relatório (laudo HTML)
- Um arquivo só, que abre sem internet em qualquer navegador (só o fundo dos mapas precisa dela); para PDF, imprima pelo navegador
- Sumário, cadeia de custódia, mapa, gráficos, tabelas e as análises que se aplicam aos dados
- Logo, cores, marca-d'água e assinaturas configuráveis
- SHA-256 do arquivo registrado na trilha de auditoria ao gerar
- **Conferir um laudo já entregue**: envie o HTML e o sistema diz se ele é idêntico ao que
  foi gerado, se mudou ou se não consta neste computador

### Análise Avançada

**📊 Visão Geral**
- IPs únicos, pontuação média de risco, uso de VPN/proxy, provedores e saúde dos dados
- Top 10 IPs por risco e resumo executivo em TXT

**🛡️ Risco e Ameaças**
- **Pontuação de risco**: 0 a 100 por IP, com o detalhamento dos fatores
- **VirusTotal + AbuseIPDB**: pontuação combinada de ameaça (0 a 100). IP que a fonte não respondeu sai como "Não verificado", com o motivo
- **Shodan**: serviços e portas expostas, portas perigosas e vulnerabilidades conhecidas (CVEs)
- **Tor**: verificação contra duas fontes oficiais do Tor Project. A lista só traz saídas IPv4, então IPv6 fora dela consta como não verificado

**🕐 Padrões Temporais**
- **Atividade**: análise horária, dias mais ativos e rotina
- **Silêncio Digital**: identifica intervalos sem atividade (possível troca de dispositivo, viagem ou evasão)
- **Validação de Fuso Horário**: compara o fuso da localização do IP com o padrão de atividade
- **Timing por Provedor**: distribuição horária e tipo de uso de cada provedor, com transições A→B→A

**⚖️ Comparação A/B de Períodos**
- Dois intervalos de data do mesmo resultado, com indicadores lado a lado e a diferença entre eles
- O que mudou: provedor e cidade com mais registros, e os que só aparecem em B
- Listas de IPs exclusivos de A ou B

**🌐 Geolocalização**
- **Histórico Geo**: mudanças de localização de um mesmo IP entre consultas, sinal de que ele pode ter mudado de dono
- **Sub-redes**: padrões por sub-rede (/24 IPv4, /48 IPv6)
- **Padrões de Vida**: agrupa registros por proximidade para apontar locais frequentes e desvios de rotina

**🔗 Correlação**
- **Correlação Cruzada**: IPs em comum entre vários alvos e comparação lado a lado
- **Mesmo IP em horários próximos**: aponta alvos com o mesmo IP na mesma janela de tempo, a confirmar com o provedor
- **Cadeias de Relay**: sequências de VPN/proxy por proximidade de horário entre IPs distintos

**🕵️ Comportamento**
- **Perfil do Alvo**: provedores, cidades estimadas pelos IPs, horas com mais registros e padrão diurno ou noturno
- **VPN/Proxy Heurístico**: indícios de VPN pelo comportamento (rotação de IP, variedade de ASN, salto residencial)
- **Confiança de IP**: classifica cada IP como "Real", "Incerto" ou "Mascarado"
- **Números Descartáveis**: contatos com poucas aparições (interceptação)

### 🔍 Análise Investigativa

Escolhe, com critérios explícitos, os IPs mais úteis para o pedido de dados cadastrais ao provedor:

- **Prioridade IPv6** — IPv6 é selecionado preferencialmente (mais rastreável que IPv4 via CGNAT). IPv4 só é usado quando não há IPv6 disponível
- **Âncoras Temporais** — Para cada provedor, seleciona obrigatoriamente o primeiro e o último registro cronológico
- **Diversificação de Horário** — A partir de 5 IPs por provedor, inclui 1 registro noturno e 1 diurno, se o provedor tiver registro nesses turnos. Com 3 ou 4, pode faltar um deles. A tela mostra quantos há em cada turno
- **IPs por Provedor** — De 3 a 10, à sua escolha
- **Pontuação** — Proximidade com a data do fato (40 pts), recorrência do provedor (20), período (15), continuidade (15), IPv6 (+5), proxy (−10)
- **Seleção de Provedores (Top 3)** — Verifica se os 3 provedores cobrem mais de 80% dos registros válidos
- **IPs de Atenção** — IPs do dia do fato fora dos 3 provedores, IPs com pontuação alta de outros provedores e IPs de datacenter/VPN/proxy
- **Resumo Narrativo** — Texto gerado a partir das contagens dos dados selecionados
- **Detecção de Usuário Único** — Pontuação de 0 a 100 com 7 indicadores
- **Agrupamento IPv6 /64** — Agrupa IPs do mesmo prefixo, em geral do mesmo roteador
- **Detecção de CGNAT** — Identifica IPs IPv4 na faixa 100.64.0.0/10, compartilhados por vários usuários
- **Snapshots** — Salve a análise e compare a evolução entre datas

### 📂 Modo Offline
- Carregue um resultado já enriquecido (CSV ou Excel) em **Entrada → Modo Offline**
- Mapa, estatísticas e análises sem consultar a ip-api

### Exportação Multi-formato
- **Excel (.xlsx)** — linhas coloridas por reputação do IP e cabeçalho estilizado. Acima do limite do próprio Excel (1.048.575 linhas por planilha), o resultado continua em `Resultado (2)`, `Resultado (3)`…, e a tela informa
- **CSV (;)** — separador ponto e vírgula, com acentuação que o Excel lê direto
- **JSON** — para uso em outros sistemas
- **HTML** — laudo com gráficos, mapa e cadeia de custódia
- **KML e GeoJSON** — Google Earth e sistemas de mapas
- **Exportar Tudo (ZIP)** — CSV, JSON, Excel e um laudo sem as análises, num arquivo só. O laudo completo sai da página Relatório

### 🔒 Segurança
- **Senha de acesso opcional**, guardada em forma cifrada (Argon2), com bloqueio de 5 minutos após 5 tentativas erradas
- **Chaves dos serviços** nunca reaparecem na tela; a trilha registra a troca, sem o valor
- **Trilha de auditoria encadeada**: cada evento leva o hash do anterior, e a tela verifica se algo foi alterado
- **Cadeia de custódia**: cada resultado registra os arquivos de origem, com SHA-256
- **Fórmula injetada**: valores que o Excel executaria como fórmula são neutralizados ao exportar
- **Air-gapped**: nenhuma consulta de IP sai do computador (ip-api só pelo cache; VirusTotal, AbuseIPDB, Shodan, Tor e Google Maps desligados)
- **Cache assinado**: leva as consultas já feitas para um computador sem internet, com verificação de integridade

### 📈 Arquivos Grandes
- Testado com 202 mil linhas
- A tabela mostra até 1.000 linhas e **sempre informa o total real**; a exportação leva todas
- Acima de 50 mil linhas, as análises pesadas só rodam quando você clica no botão delas, e o Excel é gerado com barra de progresso

### ⚙️ Configurações (6 abas)

| Aba | Funcionalidade |
|-----|---------------|
| **Consulta de IPs** | Consumo da ip-api e do Google Maps, modo air-gapped e lista do Tor |
| **Chaves de acesso** | ip-api, VirusTotal, AbuseIPDB, Shodan e Google Maps: salvar, trocar e remover. Valem na hora |
| **Dados guardados** | Pasta dos dados, cache, sessões gravadas e histórico |
| **Formatos aceitos** | Um exemplo de cada formato de entrada e os formatos de saída |
| **Marca e assinaturas** | Logo, cores, marca-d'água e assinaturas do laudo |
| **Trilha de auditoria** | Últimos eventos e verificação de integridade |

### 📄 Páginas (16 páginas em 5 grupos)

| Grupo | Página | Descrição |
|-------|--------|----------|
| **Dados** | Entrada | Arquivo, texto colado, modo offline, progresso e cancelamento |
|  | Interceptação | Interceptação telemática do WhatsApp |
|  | Resultados | Tabela, filtros, ficha do IP, grafo de rede e exportações |
| **Análise** | Visão Geral | Indicadores, Top 10 IPs por risco e resumo executivo |
|  | Estatísticas | Provedores, países, cidades, horários e mapa de calor |
|  | Padrões Temporais | Análise horária, silêncio digital, fuso e timing por provedor |
|  | Comportamento | Perfil do alvo, indícios de VPN/proxy, confiança de IP, números descartáveis |
|  | Risco e Ameaças | Pontuação de risco, VirusTotal, AbuseIPDB, Shodan e Tor |
|  | Correlação | IPs em comum entre alvos, horários próximos e cadeias de relay |
|  | Comparação A/B | Dois períodos: indicadores, diferenças e IPs exclusivos |
| **Mapas** | Mapa | Marcadores, clusters, heatmap, rota temporal e visão investigativa |
|  | Google Maps | IPs em volta de um endereço, em mapa ou satélite (exige chave) |
|  | Geolocalização | Histórico geo, sub-redes e padrões de vida |
| **Conclusão** | Investigativa | Análise investigativa, snapshots e saúde dos dados |
|  | Relatório | Laudo HTML e conferência de laudo já entregue |
| **Sistema** | Configurações | Consultas, chaves, dados guardados, formatos, marca do laudo e trilha |

Com dados carregados, uma faixa no alto de cada página mostra o alvo, os registros, os IPs, o período e os avisos pendentes. O tema claro ou escuro se escolhe no menu do canto superior direito.

<a id="instalacao"></a>

## 🛠️ Instalação

### Requisitos
- Windows 10 ou 11, de 64 bits (testado no Windows 11)
- Cerca de 400 MB livres: 116 MB do ZIP e 256 MB do programa extraído
- Internet para consultar IPs e mostrar o fundo dos mapas

### 1. Conferir o arquivo

Clique com o botão direito num espaço vazio desta pasta, escolha **Abrir no Terminal** (no Windows 10, segure Shift e escolha **Abrir janela do PowerShell aqui**) e rode:

```powershell
Get-FileHash LogEnrichment-5.8.zip
```

O código mostrado tem de ser igual ao do arquivo `.sha256`, que abre no Bloco de Notas. Maiúsculas e minúsculas não importam. Se for diferente, não use: peça outra cópia a quem enviou.

### 2. Extrair e abrir

1. Clique com o botão direito no ZIP, escolha **Extrair Tudo** e indique uma pasta, por exemplo `C:\LogEnrichment`. De dentro do ZIP o programa não funciona
2. Na pasta extraída, abra `LogEnrichment.exe`
3. O sistema aparece no navegador, em <http://localhost:8501>

**Deixe a janela preta aberta** enquanto usa. Para encerrar, feche-a. Se fechar só o navegador, o sistema continua ligado: volte pelo endereço acima.

> **Aviso do Windows:** o programa não tem assinatura digital, que é paga, e o Windows pode mostrar "O Windows protegeu o computador". Com o código do passo 1 conferido, clique em **Mais informações** e em **Executar assim mesmo**.

A primeira abertura pode levar cerca de um minuto, enquanto o antivírus examina o programa.

### 3. Cadastrar as chaves (opcional)

Sem nenhuma chave o sistema já consulta provedor e localização, pelo plano gratuito da ip-api. Em **Configurações → Chaves de acesso**, cole as que tiver e clique em **Salvar**:

| Serviço | O que acrescenta |
|---------|------------------|
| **ip-api** (paga) | Consulta sem limite por minuto e com criptografia |
| **VirusTotal** | Reputação dos IPs (gratuito: 4 consultas por minuto) |
| **AbuseIPDB** | Denúncias de abuso contra os IPs (gratuito: 1.000 consultas por dia) |
| **Shodan** | Portas e serviços expostos |
| **Google Maps** | IPs em volta de um endereço |

### 4. Exigir senha ao abrir (opcional)

1. No Terminal, na pasta do programa, rode:

   ```powershell
   .\LogEnrichment.exe --gerar-senha
   ```

2. Digite a senha duas vezes (ela não aparece) e copie o texto gerado
3. Abra o arquivo `.env` da [pasta dos dados](#pastas) no Bloco de Notas, cole o texto depois de `AUTH_PASSWORD_HASH=` e salve
4. Feche o sistema e abra de novo

A senha protege a tela. Os arquivos da pasta dos dados não são criptografados.

### Atualizar ou remover

- **Atualizar**: feche o sistema, apague a pasta do programa e extraia a versão nova no lugar. Os dados não são afetados, porque ficam em outra pasta
- **Remover**: apague a pasta do programa. A pasta dos dados fica; só a apague se tiver certeza de que nenhum caso depende dela

<a id="uso"></a>

## 📖 Uso

### 1. Enriquecimento de Logs de Acesso

1. Acesse a página **Entrada**
2. Preencha o campo **Alvo** (número de telefone ou identificador)
3. Carregue o arquivo do provedor (TXT, CSV, Excel, PDF ou HTML) ou cole o texto na aba correspondente
4. O sistema detecta o formato e mostra uma pré-visualização. Confira quantos registros o documento traz e quantos foram lidos
5. Clique em **Iniciar Processamento** e acompanhe a barra de progresso
6. Para cancelar um processamento longo, abra **outra aba** e use **Solicitar cancelamento**
7. Veja os dados em **Resultados**, **Estatísticas** e **Mapa**. Em **Resultados**, marque uma linha para abrir a ficha do IP
8. Exporte em CSV, JSON, Excel ou ZIP, em **Resultados**
9. Gere o laudo em **Relatório**

### 2. Interceptação Telemática do WhatsApp

1. Acesse a página **Interceptação**
2. Carregue o arquivo ZIP (15 dias) ou um HTML individual
3. Clique em **Processar Interceptação**
4. Baixe o resultado em CSV, Excel ou JSON

### 3. Consulta à ip-api (gratuita e paga)

| Modo | Limite | Criptografia (HTTPS) |
|------|--------|----------------------|
| **Gratuito** (sem chave) | 15 lotes de 100 IPs por minuto | Não |
| **Pago** (com chave) | Ilimitado | Sim |

O sistema respeita o limite sozinho e mostra o consumo em Configurações → Consulta de IPs. O limite vale para o endereço de internet: computadores na mesma rede dividem os mesmos 15 lotes. O plano gratuito só permite uso não comercial.

### 4. Trabalhar sem consultas externas

Ligue **Air-gapped (somente cache local)** em Configurações → Consulta de IPs. Vale até fechar a página. Para deixar sempre ligado, use `AIR_GAPPED=true` no `.env`. O fundo dos mapas continua sendo baixado da internet, se houver conexão.

<a id="formatos"></a>

## 📄 Formatos de Entrada Suportados

### Formato 1: Genérico (Lista de IPs)
```
198.51.100.20
2001:db8:18bf:9681:1:0:70f2:df19
198.51.100.18
```

### Formato 2: Meta Platforms (Instagram/Facebook)
```
IP Address
198.51.100.10:22859
Time
2025-09-29 11:15:01 UTC
```
A porta lógica é extraída como coluna separada (`Porta`). IPv6 vem entre
colchetes quando há porta: `[2001:db8::1]:63629`.

**Porta lógica em qualquer formato:** desde 20 de julho de 2026 as respostas dos
provedores têm de trazer a porta de origem. O sistema lê `IP:porta` em todos os formatos
e, em planilhas e nas tabelas do Google, também uma coluna própria (`Porta`, `Source Port`,
`Porta Lógica`...). A coluna `Porta` só aparece no resultado quando o documento a traz.

**Quebra de página:** nos documentos HTML da Meta e do WhatsApp, um campo pode ser
partido pela virada de página — o rótulo fica numa página e o valor na seguinte. O
sistema junta as duas partes.

### Formato 3: WhatsApp (Log de Acesso)
```
Time
2025-12-10 18:58:48 UTC
IP Address
2001:db8:8e90:866e:d4ba:a89a:bcd8:8dc7
```
São lidas as duas formas em que o WhatsApp responde: a antiga (`Time` antes do IP, sem
porta) e a de 2026 (IP antes do horário, com `IP:porta` na maioria dos registros, na seção
`sb_clear_ip_addresses` do HTML).

### Formato 4: Google
```
IP ACTIVITY

Timestamp   IP Address  Activity Type
2023-02-25 04:34:32 Z   2001:db8:82ae:6fb1:1:1:b8eb:1d22    Login
```

### Formato 5: Preservation Google (CSV do Google Takeout)
```csv
Gaia ID,Activity Timestamp,IP Address,Proxiedhost IP Address,Is Non-routable IP Address,User Agent String,Product Name
100000000001,2026-03-11 02:49:39 UTC,2001:db8:85c1:b496:81e9:9e8e:a396:d027,,No,App : YOUTUBE_APP. App Version : 21.10.2. Os : IOS_OS.,YouTube
100000000001,2026-03-11 02:33:59 UTC,198.51.100.14,,No,App : GMAIL_APP. App Version : 6.0.260302.,Gmail
```
Arquivo CSV gerado pelo Google Takeout (nome padrão: `Activities - A list of Google services accessed by your devices.csv`).
Detectado automaticamente pelas colunas `Activity Timestamp`, `IP Address` e `User Agent String`.
A coluna `User_Agent` é extraída e incluída na saída. IPs não roteáveis são filtrados automaticamente.

### Formato 5a: Google Aggregated Activities — serviços (CSV)
```csv
GAIA ID,Last Activity Timestamp,First Activity Timestamp,Days Active,Identifier Type,ID,Multilogin Used,Authentication Channel
100000000000000000001,2025-11-03 01:40:10 UTC,2025-10-15 12:00:00 UTC,15,IP address,2001:db8:5a1e:6400:1:2:3:aa55,NO,
100000000000000000001,2025-11-01 17:50:00 UTC,2019-01-20 15:00:00 UTC,700,IP address,198.51.100.20,NO,PASSWORD + PASSWORD
100000000000000000001,2025-10-29 23:10:00 UTC,2021-03-10 17:40:00 UTC,1200,Product,SEARCH,NO,
```
Nome padrão do arquivo: `Aggregated Activities - An aggregated representation of the Google services accessed by your device.csv`.
Cada linha é um identificador (IP, User agent, Product, fingerprint do aparelho...) com o
**intervalo agregado** pelo Google — primeiro e último uso —, não um acesso. Só as linhas
`IP address` entram, **uma por IP**; as demais são contadas por tipo e declaradas na
pré-visualização.

| Coluna | Origem |
|--------|--------|
| `Primeiro_Uso` / `Ultimo_Uso` | `First` / `Last Activity Timestamp`, convertidos de UTC para o fuso configurado |
| `Data` | Igual a `Ultimo_Uso` — é a coluna que as análises e o `Periodo` leem |
| `Dias_Ativos_Google` | `Days Active` exatamente como veio. O Google **não diz quais dias** foram |
| `Dias_Corridos` | Último − primeiro + 1, em **dias de calendário UTC** |
| `Canal_Autenticacao` / `Multilogin` | `Authentication Channel` / `Multilogin Used`, crus |

`Dias_Corridos` é contado em UTC, e não no fuso local, porque é nessa base que o Google
conta o `Days Active`. Num IP cujo intervalo cruza a meia-noite
UTC, a conta feita à mão sobre `Primeiro_Uso`/`Ultimo_Uso` (fuso local) pode dar um dia a
menos. Quando `Dias_Ativos_Google` é maior que `Dias_Corridos` (o Google às vezes informa
2 dias para um único instante), o valor do Google é preservado e a ocorrência é contada.
Sem alvo informado, o GAIA ID vira o `Alvo`.

### Formato 5b: Google Aggregated Activities — conexões (CSV)
```csv
GAIA ID,Last Connection Timestamp,First Connection Timestamp,Identifier Type 1,ID 1,Identifier Type 2,ID 2
100000000000000000001,2025-11-03 01:25:51 UTC,2025-10-15 20:16:56 UTC,IP address,2001:db8:5a1e:6400:1:2:3:aa55,SID cookie authentication time,2025-08-02 15:16:39 UTC
100000000000000000001,2025-11-02 21:38:11 UTC,2025-10-15 15:12:13 UTC,Font fingerprint,1234567890123456789,IP address,2001:db8:5a1e:6400:1:2:3:aa55
```
Nome padrão do arquivo: `Aggregated Activities - connections between identifiers seen together in authenticated sessions.csv`.
Cada linha é um **par de identificadores vistos juntos** numa sessão autenticada, com a
janela daquele par. O IP pode estar em qualquer um dos lados. A saída tem **uma linha por
par**, como no arquivo: o mesmo IP se repete, uma vez por identificador vinculado.

| Coluna | Origem |
|--------|--------|
| `Vinculado_Tipo` / `Vinculado_Valor` | O outro lado do par, cru. O SID cookie é um timestamp, mas identifica a sessão e mantém o `UTC` literal |
| `Primeiro_Uso` / `Ultimo_Uso` / `Data` | Janela do par, no fuso configurado; `Data` = último uso |
| `Dias_Corridos` | Último − primeiro + 1 do par, em dias UTC |

Os dois arquivos são **respostas distintas** e cada um gera o próprio resultado. Com o
processamento incremental ligado, processar um e depois o outro no mesmo arquivo de saída
é recusado antes de qualquer consulta à API, sem tocar no arquivo existente: escolha outro
arquivo de saída. Em ambos, contagem de linhas **não é contagem de acessos**.

### Formato 6: Discord (PDF)
```
User ID:                     1234567890123456789
Username:                    usuario_exemplo#0
Email:                       usuario@example.com
Email verified:              Yes
Phone number:                Not found
Registration IP:             Not found
Registration Time (UTC):     2025-04-29 18:00:50
Last Seen Time (UTC):        2025-05-14 01:43:39
Last Seen IP:                198.51.100.13

Session Start (UTC)    IP Address
2025-05-14 00:47:29    198.51.100.13
2025-05-13 23:55:51    198.51.100.16
2025-05-12 08:46:41    198.51.100.16
```
PDF gerado pelo Discord contendo dados do usuário (User ID, Username, Email) e tabela de sessões com timestamps e IPs.
Detectado automaticamente pela presença de `Session Start (UTC)` com `User ID:` ou `Username:`.
As colunas `User_ID`, `Username` e `Email` são extraídas e incluídas na saída.

### Formato 7: TikTok (PDF)
```
Events IP Data
Date: 27/07/2026 03:04:43PM (UTC +00)
IP: 203.0.113.45
Event: video_play
Country: Brazil
Date: 27/07/2026 03:04:31PM (UTC +00)
IP: 203.0.113.45
Event: like
Country: Brazil
```
PDF "Events IP Data" gerado pela TikTok Pte. Limited contendo registros de eventos (video_play, like, follow, publish, send_message, etc.) com data/hora UTC, IP e país.
Detectado automaticamente pela presença de `Events IP Data` ou `TikTok Pte`.
A coluna `Evento` é extraída e incluída na saída (após `Ip`); rodapés de página intercalados são tratados automaticamente.

### Formato 8: Interceptação Telemática (WhatsApp HTML)
Arquivo `records.html` gerado pelo WhatsApp contendo:
- **Message Log**: Mensagens criptografadas (text, voice, image, video, sticker, etc.)
- **Call Log**: Chamadas de áudio e vídeo (offer, accept, terminate, reject)

Suporta upload de ZIP com 15 dias de interceptação (ZIP contendo ZIPs internos com records.html).

<a id="colunas"></a>

## 📊 Colunas de Saída

### Log de Acesso (CSV / Excel .xlsx)

| Coluna | Descrição |
|--------|-----------|
| Alvo | Identificador (telefone ou outro) |
| Ip | Endereço IP extraído |
| Porta | Porta lógica de origem, quando o documento a traz |
| Evento | Tipo de evento da conta (apenas TikTok: video_play, like, follow, etc.) |
| User_Agent | User Agent do dispositivo (apenas Preservation Google) |
| Vinculado_Tipo / Vinculado_Valor | Identificador visto junto com o IP (apenas Google Aggregated Activities — conexões) |
| Primeiro_Uso / Ultimo_Uso | Intervalo agregado pelo Google, no fuso configurado (apenas Google Aggregated Activities) |
| Dias_Ativos_Google | `Days Active` informado pelo Google (apenas Google Aggregated Activities — serviços) |
| Dias_Corridos | Último − primeiro + 1, em dias UTC (apenas Google Aggregated Activities) |
| Canal_Autenticacao / Multilogin | `Authentication Channel` / `Multilogin Used` (apenas Google Aggregated Activities — serviços) |
| Data | Data/hora convertida para o fuso configurado |
| Data_Fuso | Fuso horário configurado |
| Ip_Dono | Provedor/proprietário do IP |
| Ip_AS | Sistema Autônomo (ASN) |
| Ip_Regiao | Estado/Província |
| Ip_Cidade | Cidade |
| Ip_Pais | País |
| Ip_Pais_Codigo | Código ISO do país (BR, US, etc.) |
| Ip_Movel | Conexão móvel; vazio quando o IP não teve resposta da consulta |
| Ip_Proxy | Proxy/VPN; vazio quando não consultado |
| Ip_Hospedagem | Hospedagem/datacenter; vazio quando não consultado |
| Ip_Tor | Saída do Tor: `True`/`False` quando verificado; vazio quando não verificado |
| Tor_Lista_Data | Data da lista do Tor usada na verificação (só existe quando houve verificação) |
| Ip_Lat / Ip_Lon | Coordenada estimada do IP |
| Reputação | Classificação do IP; "Não consultado" quando não houve resposta |
| Periodo | Diurno (6h-18h) / Noturno |
| ISO_Date | Data em formato ISO 8601 |

Resultados gerados antes da v5.6 não têm as colunas de país. Ao reabrir um deles, as telas e o
laudo dizem que o país não foi informado.

### Interceptação Telemática (CSV / Excel .xlsx)

| Coluna | Descrição |
|--------|-----------|
| FROM | Número do remetente |
| Sender IP | Endereço IP do remetente |
| Sender Port | Porta lógica do remetente |
| Data | Data/hora convertida para o fuso configurado |
| Data_Fuso | Fuso horário configurado |
| Ip_Dono | Provedor/proprietário do IP |
| Ip_AS | Sistema Autônomo (ASN) |
| Ip_Regiao | Estado/Província |
| Ip_Cidade | Cidade |
| Ip_Pais | País |
| Ip_Pais_Codigo | Código ISO do país |
| Ip_Movel | Conexão móvel; vazio quando não consultado |
| Ip_Proxy | Proxy/VPN; vazio quando não consultado |
| Ip_Hospedagem | Hospedagem/datacenter; vazio quando não consultado |
| Reputação | Classificação do IP; "Não consultado" quando não houve resposta |
| Periodo | ☀️ Diurno (6h-18h) / 🌙 Noturno |
| ISO_Date | Data em formato ISO 8601 |
| type | Tipo: message/text, message/voice, call/audio, etc. |

Na tela, as colunas aparecem com nomes legíveis (`Ip_Dono` como "Provedor", `Ip_AS` como "Sistema autônomo"). Os nomes acima são os do CSV e do Excel.

<a id="configuracao"></a>

## ⚙️ Configuração

### Pela tela
Chaves, marca do laudo, air-gapped e limpeza de dados ficam na página **Configurações**.

### Pelo arquivo `.env`
O restante fica no arquivo `.env`, na [pasta dos dados](#pastas). Abra-o no Bloco de Notas, altere, salve e **abra o sistema de novo**.

| Variável | Descrição | Padrão |
|----------|-----------|--------|
| `TZ_OFFSET_HOURS` | Diferença do fuso em relação ao UTC | `-3` |
| `TZ_LABEL` | Nome do fuso que aparece nos resultados | Automático |
| `AIR_GAPPED` | `true` para nunca consultar serviços externos | `false` |
| `AUTH_PASSWORD_HASH` | Senha de acesso, gerada com `--gerar-senha` | (vazio) |
| `GOOGLE_MAPS_MONTHLY_LIMIT` | Máximo por mês, neste computador, de mapas e de endereços | `2000` |
| `RETENTION_AUDIT_DAYS` | Dias até arquivar os eventos antigos da trilha (nada é apagado) | `90` |
| `RETENTION_CACHE_DAYS` | Dias que uma consulta fica em disco como histórico. Depois de 30 ela não é mais usada como atual | `180` |
| `AUDIT_HMAC_SECRET` | Segredo opcional que assina a trilha de auditoria | (vazio) |
| `CACHE_HMAC_SECRET` | Segredo para exportar e importar o cache assinado, igual nos dois computadores | O da trilha |

As chaves dos serviços ficam no mesmo arquivo, mas é mais simples cadastrá-las pela tela.

### Comandos do programa
No Terminal, na pasta do programa:

| Comando | O que faz |
|---------|-----------|
| `.\LogEnrichment.exe --dados "D:\Meus casos"` | Passa a guardar os dados nessa pasta. Feche o sistema antes |
| `.\LogEnrichment.exe --gerar-senha` | Gera o valor de `AUTH_PASSWORD_HASH` |
| `.\LogEnrichment.exe --atualizar-tor` | Atualiza a lista do Tor, se estiver vencida. Serve para o Agendador de Tarefas |

<a id="pastas"></a>

## 📁 Pastas e Arquivos

Os dados ficam **fora da pasta do programa**, para que atualizar não apague nada. O padrão é uma pasta de cada usuário do Windows; cole o endereço na barra do Explorador de Arquivos para abri-la:

```
%LOCALAPPDATA%\Log Enrichment
```

O caminho em uso aparece na janela preta e em Configurações → Dados guardados.

```
Pasta do programa (trocada a cada versão)
├── LogEnrichment.exe
├── LEIA-ME.txt                 # Resumo destas instruções
├── LICENCAS.txt                # Licenças das bibliotecas usadas
└── _internal\                  # Partes do programa: não altere

Pasta dos dados (nunca é trocada)
├── output\csv\                 # Planilhas dos resultados
├── data\sessions\              # Resultados que podem ser reabertos
├── logs\audit_trail.jsonl      # Trilha de auditoria
├── logs\log_enrichment.log     # Detalhe dos erros
├── cache_backups\              # Cópias do cache
├── ip_cache.json               # Consultas já feitas
├── processing_history.json     # Histórico dos últimos 50 processamentos
├── tor_exit_nodes.json         # Lista do Tor
└── .env                        # Chaves de acesso, senha e opções
```

O laudo e o que você baixa pela tela vão para a pasta de downloads do navegador.

**Faça cópia de segurança da pasta dos dados.** A trilha de auditoria faz parte da cadeia de custódia: não altere nem apague os arquivos dela.

**Para usar outra pasta**, crie-a, feche o sistema e rode uma vez o comando `--dados` acima. A escolha fica guardada. O comando não copia o que já existe: se quiser levar os dados atuais, copie-os antes. A pasta também pode ser a de uma instalação antiga. Não use a mesma pasta em dois computadores ao mesmo tempo.

**Para passar o programa a um colega**, envie só o conteúdo desta pasta. Nunca entregue a sua pasta dos dados nem o arquivo `.env`.

<a id="problemas"></a>

## 🛠️ Solução de Problemas

### Abertura
- **"O sistema já está aberto"**: use a página que abriu no navegador ou vá a <http://localhost:8501>
- **"Outro programa está usando a porta 8501"**: feche o outro programa. Se não souber qual é, reinicie o computador
- **"A pasta dos dados não foi encontrada"**: ela fica num pendrive ou disco externo desligado? Conecte-o e abra de novo
- **A janela preta abre e fecha, ou nada acontece**: confira se o ZIP foi extraído inteiro e se o antivírus não pôs algum arquivo em quarentena

### Consultas
- **Consulta recusada por excesso (429)**: o sistema espera o tempo que a ip-api pede e continua sozinho. Se for frequente, outro computador na mesma rede pode estar consultando; veja o consumo em Configurações ou use a chave paga
- **Demora ou falha de conexão**: verifique a internet; o sistema tenta 3 vezes
- **"Não consultado" ou "Não verificado"**: a consulta não teve resposta. Isso não quer dizer que o IP esteja limpo

### Laudo HTML
- **SHA-256 do arquivo não confere com o da tela**: algum programa alterou o laudo depois de gerado. Abrir e salvar de novo pelo navegador também muda o arquivo: guarde o original baixado

### Lista do Tor
- **Lista desatualizada**: use o botão **Atualizar lista Tor** em Configurações → Consulta de IPs
- **Atualização agendada**: crie no Agendador de Tarefas do Windows uma tarefa que rode `LogEnrichment.exe --atualizar-tor` a cada 6 a 12 horas

O detalhe dos erros fica em `logs\log_enrichment.log`, na pasta dos dados. Esse arquivo pode conter dados do caso: confira antes de enviar a alguém.

## 📜 Licença

O Log Enrichment é distribuído sob a licença MIT (`_internal\LICENSE`). As licenças das bibliotecas usadas estão em `LICENCAS.txt`, na pasta do programa.

## 👨‍💻 Autor

**Desenvolvido por TWalking com ajuda da AI**
