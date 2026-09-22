# Investigação e recuperação

Preparado em 2026-09-21. Os comandos definitivos de backup e retorno de banco/containers dependem do inventário IFBA; não inventar nomes de recursos nem restaurar arquivos sobre banco em uso.

## Logs e evidências

A CLI escreve no terminal e em JSON/journal quando solicitado. Não armazena corpo HTTP, respostas de erro da API NPM, variáveis Docker ou token. Em inspeção do NPM real, usar o nome confirmado do container e coletar apenas o trecho necessário; logs de inicialização do laboratório podem conter sua senha gerada.

```sh
umask 077
servcheck audit 127.0.0.1 --ports 80 --timeout 1 > diagnostico-local.log 2>&1
```

Esse exemplo é de loopback, não diagnóstico do IFBA. Não executar `docker logs` contra nome adivinhado ou despejar logs integrais no vault.

| Sintoma | Ação |
|---|---|
| `ModuleNotFoundError` no Desktop macOS | Usar o ambiente externo documentado; `.pth` com `UF_HIDDEN` pode ser ignorado pelo Python |
| Relatório falha por arquivo existente | Preservar coleta anterior ou escolher novo nome; `--overwrite` é explícito |
| Código 3 com Nmap/Docker/nftables | Conferir dependência, socket, permissão e conclusão da coleta; não tratar resultado vazio como saudável |
| TCP responde, TLS falha | Conferir nome/SNI, cadeia, validade e protocolo; não usar opção de desativar validação |
| HTTP 200 com marcador ausente | Pode ser página padrão ou serviço errado; conferir domínio, Host/SNI e backend |
| HTTP 401 esperado | Configurar a política com status esperado; não classificar automaticamente como indisponibilidade |
| API HTTP 401/403 | Conferir token/permissão pelo responsável; corpo da resposta é omitido deliberadamente |
| Plano obsoleto | Reconsultar estado e gerar outro plano; não sobrescrever mudança concorrente |
| API aceitou, mas verificação falhou | Consultar stage e recurso no journal; pode ser recarga, DNS, porta, certificado ou aplicação |
| Timeout na emissão ACME | Solicitação pode continuar no NPM; verificar lista de certificados antes de repetir |

## Estados do journal

| Stage | Significado e procedimento |
|---|---|
| `mutation_started` | A chamada pode ter chegado sem resposta; reconciliar manualmente o recurso na API. Retorno automático recusado |
| `configured_unverified` | ID da mudança conhecido; configuração/saúde ainda não aprovadas. Se fingerprint foi salvo e estado não mudou, retorno explícito pode restaurar |
| `verified` | Configuração e sondagens HTTP/TLS do plano passaram; não prova saúde de serviços fora desse escopo |
| `rollback_started` | Retorno iniciado, resultado ainda não confirmado; reconciliar manualmente antes de repetir |
| `rolled_back` | Configuração anterior restaurada ou recurso criado removido; saúde anterior precisa de verificação própria |
| `certificate_request_started` | Solicitação de emissão com resultado ainda não confirmado |
| `certificate_created` | ID de certificado recebido; não significa HTTPS associado/renovação testada |

Os journals são escritos antes da alteração e atualizados por substituição atômica. Nenhum journal existente é reutilizado automaticamente para nova mudança. Certificados emitidos não são apagados pelo rollback de proxy; podem estar compartilhados e exigem decisão separada.

## Retorno restrito da CLI

1. Confirmar URL/token e, quando necessário, a mesma CA vinculada ao plano.
2. Rever journal e estado remoto. O retorno recusa alterações posteriores inclusive em campos que o servcheck não gerencia, comparando fingerprint da configuração.
3. Executar `servcheck proxy rollback --journal CAMINHO_REVISADO --yes` somente com autorização para a mudança indicada.
4. Conferir HTTP/TLS e acesso aos serviços anteriores. O comando confirma a restauração da configuração; essa confirmação não substitui o passo de saúde.
5. Se estado for desconhecido ou tiver sofrido mudança concorrente, usar recuperação específica revisada com a TI. Não remover volumes, regras de firewall ou configuração de outros serviços.

A API NPM não oferece transação/compare-and-swap para esta sequência: a checagem de estado reduz conflito, mas não elimina uma corrida entre consulta e escrita. Não executar dois operadores sobre o mesmo recurso durante a janela.

## Retorno da instalação

Instalar cada release em diretório separado. Se a CLI apresentar regressão, voltar a usar o executável da versão anterior preservada. Não apagar evidências nem desinstalar dependências de outros projetos. Esse retorno da CLI não reverte automaticamente mudanças feitas no NPM ou na infraestrutura.
