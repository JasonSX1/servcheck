# servcheck

CLI do TCC de Geison Ferreira (IFBA): diagnóstico de serviços web, relatórios reproduzíveis e mudanças explícitas de proxy. Versão local `0.1.0`. Sem publicação ou implantação institucional em 2026-09-22.

## Executar no desenvolvimento

Python 3.12 ou superior. Dependências fixadas em `uv.lock`:

```sh
cd /Users/geison/Desktop/tcc
export UV_PROJECT_ENVIRONMENT="$HOME/.cache/servcheck/venv"
uv sync --locked
uv run --locked servcheck --version
uv run --locked servcheck --help
```

O ambiente foi colocado fora do Desktop porque arquivos `.pth` do `.venv` local receberam a flag `UF_HIDDEN` e deixaram de ser lidos pelo Python. O ambiente anterior foi preservado; nenhuma alteração de sistema foi feita para contornar isso. Em outros computadores o diretório do checkout pode ser diferente.

## Coletar e gerar relatórios

Execute apenas nos alvos/portas autorizados. Uma porta aberta sem política é uma observação, não uma vulnerabilidade:

```sh
mkdir -p evidencias
uv run --locked servcheck audit 127.0.0.1 --ports 22,80,443,8080 --output evidencias/local.json
uv run --locked servcheck report --input evidencias/local.json --format html --output evidencias/local.html
uv run --locked servcheck report --input evidencias/local.json --format json --output evidencias/copia.json
```

O relatório usa a coleta persistida e não abre rede. JSON/HTML só anunciam sucesso depois da gravação. Arquivos existentes são preservados; `audit` e `report` aceitam `--overwrite` explicitamente. Coletas e journals são criados com permissão `0600`; proteger também o diretório e as cópias compartilhadas.

Para exigir comportamento, habilite os testes correspondentes ou use `config/servcheck.example.toml`, ajustado ao serviço real:

```sh
uv run --locked servcheck audit 127.0.0.1 --ports 18088 --required-open 18088 --http-port 18088 --http-body-contains 'servcheck laboratory' --nmap --origin laboratorio --output evidencias/backend.json
uv run --locked servcheck audit servcheck.test --connect-address 127.0.0.1 --ports 18443 --tls-port 18443 --http-port 18443 --http-tls --ca-file "$HOME/.cache/servcheck/lab/certificates-dns/ca.pem" --output evidencias/tls.json
```

O segundo exemplo requer um proxy de laboratório com certificado associado. `--connect-address` fixa o IP, mantém Host/SNI e registra DNS como não testado. Sem ele, até 16 IPs resolvidos são sondados. HTTP segue no máximo cinco redirecionamentos dentro da mesma origem; não segue query, credenciais, mudança de esquema/porta ou outro domínio. O marcador HTTP compara texto UTF-8 nos primeiros 64 KiB e não armazena o corpo.

`--ping` é opcional; falha ICMP não implica queda. `--egress-host` e `--egress-port` testam TCP a partir do executor, sem autenticação SSH nem prova da regra de firewall responsável. Nunca use um endpoint de terceiro sem autorização.

Precedência de `audit`: flags explícitas → seção `[audit]` do TOML indicado por `--config` → defaults. Não há carregamento implícito de `.env`. Campos desconhecidos e políticas contraditórias são rejeitados.

| Código | Significado |
|---|---|
| 0 | Auditoria completa no escopo selecionado, sem achado acima de `--fail-on`; ou operação de relatório concluída |
| 1 | Auditoria com achado acima do limiar, `warning` por padrão |
| 2 | Uso/configuração/dados inválidos |
| 3 | Coleta/operação incompleta, erro ou diagnóstico inconclusivo |

`skipped` significa não executado. Um comando `report` bem-sucedido retorna 0 mesmo quando a coleta contém problemas: o código descreve a renderização, não a saúde do alvo.

## Comparar e avaliar

```sh
uv run --locked servcheck compare evidencias/baseline.json evidencias/pos.json --output evidencias/comparacao.json
uv run --locked servcheck evaluate docs/avaliacao/referencia.example.csv evidencias/baseline.json --output evidencias/metricas.json
```

A comparação exige mesmo alvo, origem, escopo, IPs, sistema e versão. A referência CSV precisa ser preenchida por auditoria independente; o exemplo não é resultado real. Métricas são calculadas sobre os checks classificados, com inconclusivos/ausentes e cobertura explícitos. Denominador zero produz `null`, não 100%.

## Inventário local

```sh
uv run --locked servcheck inventory --docker --output evidencias/docker.json
uv run --locked servcheck inventory --firewall --output evidencias/firewall.json
uv run --locked servcheck inventory --nft-file ruleset-autorizado.json --output evidencias/firewall-importado.json
```

Docker é consultado exclusivamente em `unix:///var/run/docker.sock`, sem usar contextos remotos. No macOS/Colima, execute o inventário dentro da VM Linux. nftables é coletado em Linux sem `sudo` automático; sem permissão o resultado fica inconclusivo. O inventário mostra chains, políticas-base e contagem de regras, não prova a correção semântica de todo o firewall nem suporta UFW/iptables diretamente.

## Proxy

Adaptador validado para NGINX Proxy Manager **2.15.1**, com versão verificada antes de usar a API. API HTTP só é aceita em loopback; API remota exige HTTPS. Token em arquivo privado do usuário, sem valor em argumentos/logs:

```sh
export SERVCHECK_NPM_URL=http://127.0.0.1:18081
export SERVCHECK_NPM_TOKEN_FILE="$HOME/.cache/servcheck/lab/token"
uv run --locked servcheck proxy plan --domain servcheck.test --backend backend --port 8080 --verification-address 127.0.0.1 --verification-port 18080 --expected-body 'servcheck laboratory' --output evidencias/plano.json
```

Revisar o plano antes de executar a mudança. Estes comandos modificam apenas a instância selecionada e precisam de autorização do operador:

```sh
uv run --locked servcheck proxy apply --plan evidencias/plano.json --journal evidencias/mudanca.json --yes
uv run --locked servcheck proxy rollback --journal evidencias/mudanca.json --yes
```

Plano obsoleto, domínio compartilhado/desativado e configuração alterada depois da aplicação são recusados. Reaplicar a configuração desejada não cria duplicata. A aplicação confirma configuração, disponibilidade no NPM e HTTP/TLS, com tentativas limitadas para aguardar recarga do NGINX. A verificação por status sem marcador não identifica por si só a aplicação correta.

Para HTTPS, passar `--certificate-id` no plano; para CA institucional/laboratório, `proxy --ca-file CAMINHO plan ...` e o mesmo arquivo na aplicação/retorno. O hash da CA é vinculado ao plano. O backend configurado por esta versão usa HTTP; backend HTTPS, wildcard, hosts multidomínio e edição arbitrária de configurações avançadas ficam fora do escopo.

`proxy certificate --domain DOMINIO_AUTORIZADO --journal ARQUIVO --yes` solicita emissão HTTP-01 pelo NPM. Isso envolve ACME público e não foi executado nesta entrega. Em timeout, a emissão pode continuar no NPM: reconciliar o journal antes de repetir. Renovação pública e DNS-01 permanecem pendentes de validação institucional.

## Testes e laboratório

```sh
uv run --locked pytest -m 'not integration'
uv run --locked pytest -m integration
uv run --locked ruff check src tests lab
uv run --locked ruff format --check src tests lab
```

Os testes de integração usam loopback e certificados temporários. Nmap precisa estar instalado para seu teste real; ausência gera skip explícito. Nenhum teste requer credencial institucional.

Laboratório macOS, sem alterar o contexto Docker ativo:

```sh
colima start servcheck-tcc --cpu 2 --memory 2 --disk 10 --vm-type vz --activate=false --ssh-config=false --mount none
python3 lab/manage.py up
python3 lab/manage.py login
uv run --locked python lab/verify.py
python3 lab/manage.py tests
python3 lab/manage.py stop
colima stop servcheck-tcc
```

`manage.py` usa Docker/Compose e perfil/socket explícito. Serviços expostos só em loopback: backend `18088`, NPM HTTP `18080`, administração `18081`, HTTPS `18443`. Senha/token e certificados de teste ficam em `~/.cache/servcheck/lab/`; a configuração Docker do laboratório é separada da configuração pessoal. O NPM registra a senha inicial nos próprios logs: não compartilhar logs brutos nem usar credencial real nesse laboratório. A VM não é configurada para iniciar no login.

`lab/verify.py` ensaia HTTP, comparação, idempotência, HTTPS com CA local e duas restaurações. Certificados locais são preservados; nenhuma emissão pública ocorre. Em falha intermediária, o script preserva o journal e recusa sobrescrever host preexistente: revisar e reverter conforme o documento de recuperação antes de repetir.

## Entrega

- [Instalação e configuração do IFBA](docs/ifba/instalacao.md)
- [Inventário institucional a preencher](docs/ifba/inventario.md)
- [Recuperação e diagnósticos](docs/ifba/rollback.md)
- [Protocolo de avaliação](docs/avaliacao/protocolo.md)
- [Validação desta versão](docs/VALIDACAO.md)

Artigos, apresentações e documentos pessoais existentes foram preservados fora do versionamento do software. O protótipo original está no commit `f05ad79`; `prototipo-cli/servcheck.py` passou a executar a CLI instalada. Escolha de licença/publicação, aprovação acadêmica, acesso IFBA e avaliação com pessoas permanecem externos à implementação local.
