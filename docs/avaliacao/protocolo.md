# Protocolo de avaliação — rascunho para o orientador

Preparado em 2026-09-21. Nenhum resultado do laboratório representa o IFBA; nenhuma avaliação com participantes foi executada. Este protocolo requer alinhamento antes da coleta institucional.

## Perguntas e comparações

1. O servcheck identifica as falhas previstas com resultados comparáveis à auditoria manual de referência?
2. Quais falhas deixam de existir depois das correções autorizadas?
3. Quanto tempo o operador leva para diagnosticar, interpretar, relatar e provisionar HTTPS?
4. Técnicos com base em CLI, mas sem especialização em segurança, concluem as tarefas previstas?

Manter separadas comparação de detecção (ferramenta × auditoria no mesmo estado) e comparação de infraestrutura (antes × depois). Melhorar a infraestrutura não demonstra sozinho precisão da ferramenta. Código de saída 0 não equivale a resultado de pesquisa positivo.

## Antes da coleta

- Definir alvo, origem, portas, política, versão de ferramenta e ambiente.
- Aprovar critérios/limiares e protocolo de repetição antes de observar resultados. Sugestão para piloto técnico: três repetições por cenário/estado; o orientador deve avaliar amostragem e análise adequada.
- Escolher auditor de referência. Registrar se desenvolvedor e avaliador forem a mesma pessoa e como as divergências serão revistas.
- Separar cenário conhecido de laboratório e falha observada no IFBA. Não introduzir defeitos em produção para fabricar baseline.
- Definir local protegido, retenção, redaction e quem pode acessar logs/dados. Autorizações e consentimentos ficam fora do repositório público.

## Matriz de cenários

| Cenário | Evidência independente | Resultado esperado |
|---|---|---|
| Serviço esperado desligado | Estado do serviço + conexão recusada | Achado; sem inferir automaticamente firewall |
| Porta exposta contra política | Política registrada + teste TCP/Nmap | Achado de exposição |
| ICMP bloqueado e HTTP funcional | Regra autorizada + resposta HTTP | Ping inconclusivo; HTTP preservado |
| DNS não resolve ou aponta para outro IP | Consulta da origem e registro esperado | Falha/limitação identificada; IP explicitamente registrado |
| Certificado expirado, não confiável ou hostname errado | Certificado e cadeia de referência | Falha específica TLS |
| Página padrão responde 200 | Conteúdo esperado da aplicação | Marcador ausente aponta serviço incorreto |
| HTTP 401 previsto | Política da aplicação | Não é classificado como falha apenas pelo status |
| Ferramenta auxiliar sem permissão | Estado do executor | Inconclusivo/erro, nunca saudável |
| Proxy criado e reaplicado | API NPM + HTTP/TLS | Sem duplicação; verificação externa |
| Alteração concorrente | Estado remoto posterior ao plano | Aplicação/retorno recusados |
| Restauração após falha | Configuração anterior + teste externo | Retorno restrito, serviços preservados |

## Coleta técnica

1. Congelar versão e checksum; registrar sistema, data/hora, origem e escopo.
2. Auditor de referência preenche CSV `check_id,expected` (`ok`/`finding`) a partir de evidência independente. Não preencher copiando o resultado do servcheck.
3. Coletar JSON de baseline antes de corrigir; executar as repetições definidas. Não sobrescrever arquivos.
4. Registrar alteração autorizada, executor, início, fim e evidência de restauração.
5. Coletar pós com a mesma versão e protocolo; se mudou versão/IP/escopo, revisar comparabilidade antes de calcular melhoria.
6. Renderizar relatórios e usar `compare`/`evaluate`. Guardar dados brutos e hipóteses de causas, separando medição e interpretação.

O CSV de exemplo contém identificadores fictícios de documentação, não resultados. Os IDs reais incluem o endereço e a porta (`tcp:IP:PORTA`, `http:IP:PORTA`, `tls:IP:PORTA`); conferir o JSON antes de identificar o check, sem copiar seu rótulo observado.

## Métricas

- Precisão = TP/(TP+FP); recall = TP/(TP+FN).
- Reportar também TN, FP, FN, total da referência, não classificados e cobertura.
- No comando `evaluate`, razões usam apenas verificações classificadas `ok`/`finding`; erros, inconclusivos, ausentes e skipped ficam em `unclassified`, com código 3. Não ocultar essa restrição ao apresentar taxas.
- Denominador zero gera `null` e deve ser apresentado como não aplicável.
- Duração: guardar cada medição, condições de execução e dispersão. Separar tempo de instalação, diagnóstico, interação humana e emissão de certificado.
- Não usar uma média isolada para afirmar equivalência estatística. Margem, método e tamanho de amostra precisam ser definidos com o orientador.

Aceite de engenharia do laboratório: ausência de sucesso fictício, detecção correta das fixtures determinísticas, exportação válida, falhas de integração explícitas e restauração ensaiada. Isso é distinto dos critérios científicos a aprovar.

## Usabilidade

Antes de recrutar, alinhar exigências institucionais e instrumento com o orientador. Não presumir aprovação ou dispensa de apreciação ética.

| Tarefa | Objetivo observável | Registro |
|---|---|---|
| Consultar ajuda/versão | Encontrar comando e confirmar versão | Tempo, conclusão e ajuda necessária |
| Auditar cenário controlado | Gerar coleta válida com política fornecida | Erros de comando e resultado |
| Interpretar falha TLS | Diferenciar TCP disponível de TLS inválido | Explicação e ajuda solicitada |
| Gerar relatório HTML | Encontrar arquivo e interpretar inconclusivos | Conclusão e dificuldade |
| Revisar plano de proxy | Identificar domínio, backend, impacto e retorno | Erros de interpretação |
| Aplicar/retornar em laboratório | Executar mudança autorizada e conferir saúde | Tempo, incidentes e conclusão |

Participantes: técnicos/administradores com experiência básica de terminal. Tarefas usam apenas laboratório, sem credenciais de produção. Registrar participante por pseudônimo, observações e assistência fornecida. Selecionar versão/idioma do SUS com o orientador e seguir seu protocolo; não inventar perguntas ou pontuação alternativa. Não preencher respostas por participantes nem apresentar ensaio do desenvolvedor como teste de usabilidade.

## Pendências de alinhamento

- [ ] Auditor de referência e tratamento de divergências.
- [ ] Critérios de sucesso, repetições, amostra e análise.
- [ ] Participantes e requisitos institucionais.
- [ ] Datas de defesa/entrega e tempo de revisão.
- [ ] Pareceres originais de Gil/Maísa e rastreio pedido → alteração → evidência.
- [ ] Fonte principal do artigo e atualização coordenada da versão acessível, slides e capturas.
