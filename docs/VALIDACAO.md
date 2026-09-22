# Validação da versão local 0.1.0

Data da execução: 2026-09-22. A validação foi feita no checkout local e não acessou o IFBA, a VPS ou qualquer serviço institucional.

## Resultado

- 74 testes passaram em macOS e no Linux da VM Colima, com dois avisos de depreciação do Typer/Click sobre streams do Click.
- `ruff check src tests lab` e `ruff format --check src tests lab` passaram.
- Cobertura medida pelo pytest-cov: 80% (906 instruções, 177 linhas não cobertas). O número é indicador de execução, não prova de correção total.
- A instalação offline foi concluída em Linux Python 3.12 com wheel, dependências com hash e `servcheck --version` 0.1.0.
- O pacote foi construído com `uv build`; o conteúdo final está acompanhado por `SHA256SUMS`.

## Rede e laboratório

O laboratório local usou NGINX Proxy Manager 2.15.1 em Colima (`servcheck-tcc`), com backend em loopback. O recibo está em `evidencias/npm-fa6b7cfb/receipt.json` e registra HTTP, comparação, reaplicação idempotente, HTTPS com CA privada, atualização e duas restaurações. ACME público não foi solicitado.

O relatório HTML foi aberto com Playwright headless shell em 1366 px e 390 px. Foram conferidos título, linhas, expansão de evidência, ausência de script executável, ausência de injeção, ausência de requisições externas e ausência de rolagem horizontal do documento. As imagens ficam em `evidencias/relatorio-laboratorio.desktop.png` e `evidencias/relatorio-laboratorio.mobile.png`.

Uma segunda execução usou alvo longo com marcação HTML e origem contendo `script`; o documento permaneceu escapado e o navegador não executou conteúdo. O inventário Docker da instalação final também foi executado no Linux da VM. A leitura de nftables sem ruleset retornou inconclusiva e, com exportação local, registrou a estrutura sem classificá-la como política correta.

## Limites

Os testes usam loopback, certificados temporários, um backend controlado e regras locais. Não medem latência ou disponibilidade da rede do IFBA, não substituem auditoria independente, não validam políticas institucionais, não provam a causa de uma regra de firewall, não exercitam renovação pública de certificado e não são resultados de participantes. Inventário de nftables registra estrutura básica; a interpretação semântica da política continua humana.

O teste de saída é TCP a partir do processo executor. Ele não autentica SSH nem identifica sozinho qual firewall causou um bloqueio. A cobertura não inclui todas as combinações de erro da API do proxy nem todas as plataformas de sistema operacional.
