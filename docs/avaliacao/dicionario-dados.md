# Dicionário de dados — schema 1

| Campo | Significado |
|---|---|
| `schema_version` | Versão do formato; leitura recusa versões desconhecidas |
| `tool_version` | Versão do servcheck que coletou |
| `run_id` | UUID da coleta |
| `target` | Hostname/IP alvo; inventário usa `local-inventory` |
| `origin` | Rótulo opcional e hostname do executor |
| `system` | Sistema e release do executor |
| `scope` | Opções efetivas; CA personalizada registrada por SHA-256 |
| `resolved_addresses` | IPs sondados; quando fornecidos explicitamente, DNS fica skipped |
| `started_at`, `finished_at` | Instantes UTC em ISO 8601 |
| `duration_ms` | Duração total medida com relógio monotônico; não inclui animação artificial |
| `checks[].id` | Identidade única da verificação |
| `checks[].status` | `ok`, `finding`, `inconclusive`, `skipped` ou `error` |
| `checks[].severity` | `info`, `warning` ou `critical`; independente de status |
| `checks[].evidence` | Endereço, porta, estado TCP, status HTTP, validade TLS ou dados de inventário permitidos |
| `checks[].recommendation` | Orientação associada ao check |
| `checks[].duration_ms` | Duração medida quando disponível; zero não é estimativa de performance |

`ok` significa aderência ao escopo específico. Porta sem política produz observação, não atestado de segurança. `inconclusive` significa evidência insuficiente; `error` indica falha de execução/integrador; `skipped` significa verificação não feita. A soma dos status é derivada dos checks, não armazenada como contagem independente.

Relatórios podem conter IPs, nomes internos e configuração de infraestrutura. Publicar somente cópia redigida e manter originais em local restrito. Corpo HTTP, cabeçalhos de autenticação, `.env` e tokens não fazem parte da coleta.

CSV de observações de usabilidade (`sessao.example.csv`): cada linha descreve participante pseudonimizado, tarefa, conclusão, duração em segundos, erros, quantidade de ajudas e observações. Células vazias significam ainda não coletado. Não substituir vazio por zero.
