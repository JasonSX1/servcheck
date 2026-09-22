# Inventário IFBA — preenchimento pendente

Data de preparação: 2026-09-21. Não houve acesso ao IFBA. Preencher com a equipe responsável antes da implantação; este documento não concede autorização.

| Campo | Valor confirmado |
|---|---|
| Responsável técnico e contato institucional | Pendente |
| Autorização para leitura e alvos/portas | Pendente |
| Autorização específica para mudanças | Pendente |
| Host/IP, porta SSH, VPN/bastion | Pendente |
| Usuário e local seguro da chave | Pendente; não registrar segredo |
| SO, versão, arquitetura e Python | Pendente |
| VM/ambiente isolado para homologação | Pendente |
| DNS interno/externo, NAT e IPv4/IPv6 | Pendente |
| Serviços/domínios/portas que devem ser preservados | Pendente |
| Proxy e versão, containers e dono de 80/443 | Pendente |
| Backend de firewall e política esperada | Pendente |
| Endpoint autorizado para teste TCP de saída | Pendente |
| Domínio delegado, responsável DNS e autoridade TLS | Pendente |
| Fonte de variáveis e mecanismo de implantação | Pendente; não assumir Dokploy |
| Diretório aprovado para instalação/evidências | Pendente |
| Backup, armazenamento, recuperação e janela | Pendente |
| Responsável pela auditoria de referência | Pendente |
| Critérios de aceite e data de entrega | Pendente |

Comandos de leitura para operador Linux autorizado:

```sh
date -Is
uname -srmo
cat /etc/os-release
python3 --version
command -v nmap
command -v docker
ss -ltn
docker version
docker ps --format '{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}'
```

Executar comandos de Docker apenas se instalado e autorizado. Não conceder acesso ao socket como parte do inventário; esse acesso permite controle amplo do host. Solicitar exportação autorizada de nftables quando aplicável; não expor `.env`, `docker inspect` completo, dumps de banco ou credenciais no vault.

Os problemas mencionados no artigo (HTTPS, firewall, proxy, rede interna) precisam de nova confirmação. Baseline e auditoria manual devem preceder a primeira correção. A VPS Vittal `31.220.94.124` não substitui o caso institucional; `69.62.96.86` não pode ser usada para produção.
