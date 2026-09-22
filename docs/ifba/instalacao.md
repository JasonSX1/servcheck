# Instalação do servcheck 0.1.0

Documento atualizado em 2026-09-22. O pacote é local e não autoriza implantação. Preencher `inventario.md`, escolher janela/responsável e ensaiar recuperação antes de alterar o IFBA. A CLI executa sob demanda e não requer daemon, canal de mensagens, job ou serviço web permanente.

## Pacote

`dist/` contém wheel, fonte, dependências Python em wheels, `requirements.txt` com hashes e `SHA256SUMS`. O bundle `dist/servcheck-0.1.0-ifba.tar.gz` reúne esses itens, configuração de exemplo e guias. Não contém token, senha, chave privada, dados de produção ou documentos pessoais. Conferir o relatório de validação; o alvo institucional ainda precisa ser inventariado.

## Instalação offline em Linux com Python 3.12+

Escolher um diretório com permissão do operador; os comandos abaixo usam o diretório extraído do bundle como diretório de trabalho e ambiente isolado em `~/.local/share/servcheck/0.1.0`. Esse é um destino sugerido, não caminho já instalado no IFBA.

```sh
sha256sum --check SHA256SUMS
python3 -m venv "$HOME/.local/share/servcheck/0.1.0"
"$HOME/.local/share/servcheck/0.1.0/bin/python" -m pip install --no-index --find-links wheelhouse --require-hashes -r requirements.txt
"$HOME/.local/share/servcheck/0.1.0/bin/python" -m pip install --no-index --no-deps servcheck-0.1.0-py3-none-any.whl
"$HOME/.local/share/servcheck/0.1.0/bin/servcheck" --version
"$HOME/.local/share/servcheck/0.1.0/bin/servcheck" --help
```

O checksum detecta corrupção e precisa ser recebido junto de uma referência confiável; não é assinatura de autoria. Não ignorar falha de hash. Se o sistema não fornecer `venv`/pip, a TI precisa instalar o pacote do SO correspondente. Nmap, ping, Docker e nftables são dependências do SO para verificações opcionais; não estão embutidos no wheel. Não executar instaladores de distribuição desconhecida por suposição.

Antes do IFBA, o bundle é instalado e executado sem rede em Linux no laboratório. Isso não garante todos os sistemas/arquiteturas existentes. As dependências de execução reunidas são wheels Python; confirmar a compatibilidade do alvo.

## Primeiro uso

1. Criar diretório privado de evidências (`umask 077`) e copiar `config/servcheck.example.toml`, ajustando portas/serviços à política real. Não executar esse exemplo sem revisar a premissa de 443 aberta e 8080 fechada.
2. Identificar origem da sondagem. Executar dentro da rede/host correto para testar saída; não usar o Mac como prova da saída do servidor.
3. Executar somente leitura contra alvo autorizado com `audit`. Guardar JSON e versão do pacote antes de corrigir qualquer serviço.
4. Conferir códigos de saída 0/1/2/3 e checks `skipped`/`inconclusive`. Relatório gerado com sucesso não significa infraestrutura saudável.
5. Comparar com auditoria manual independente; gerar HTML para revisão. Remover dados internos antes de publicar evidências.

## Variáveis e credenciais

`audit`: parâmetros explícitos → TOML selecionado → defaults; não lê `.env`. `proxy`: URL via `--url` ou `SERVCHECK_NPM_URL`; caminho do token via `--token-file` ou `SERVCHECK_NPM_TOKEN_FILE`; `--ca-file` escolhe confiança TLS personalizada. Flags substituem as variáveis correspondentes. Token com permissão `0600`, do usuário executor, fora do repositório. Não colocar o valor do token em comando, argumento, TOML ou journal.

Cada nova execução da CLI lê a configuração; não há processo permanente a reiniciar. Em um container, ambiente não muda só por editar arquivo: verificar fonte, precedência e recriação pelo fluxo adotado. Se a instituição usar Dokploy, manter variáveis persistidas no Dokploy e o deploy por push já estabelecido, sem substituir o fluxo. Nenhuma configuração Dokploy foi criada nesta entrega.

## Alterações de proxy

1. Confirmar NPM 2.15.1 e API autorizada, conflitos de portas, domínio e backend. Outra versão exige ensaio do contrato; não remover a trava para “tentar funcionar”.
2. Fazer backup consistente do banco e dos volumes reais de NPM (mapear `/data` e `/etc/letsencrypt`), conforme backend encontrado; provar restauração. Journal da CLI não substitui backup.
3. Gerar plano. Revisar domínio, backend, certificado, confiança TLS, endereço/porta de verificação, marcador público de aplicação e impacto.
4. Aplicar com `--yes` e journal exclusivo. O código não repete POST/PUT automaticamente. Validar saúde da aplicação, serviços preservados e acesso interno/externo.
5. Registrar executor, horários, release/checksum, evidências e resultado. Duração de implantação institucional permanece não medida.

Emissão pública via `proxy certificate` requer domínio elegível, HTTP-01 acessível pela porta 80 e autorização/termos configurados no NPM. Não usar a CA de laboratório no IFBA. Renovação pública e DNS-01 não foram validadas; se forem requisitos, ensaiá-las no domínio autorizado antes da homologação.
