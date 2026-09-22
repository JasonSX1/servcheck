# Implementação local — 2026-09-22

Escopo: pacote local do servcheck e preparação do IFBA. Sem push, implantação remota ou coleta institucional. Materiais acadêmicos originais permanecem fora do repositório do software e não serão sobrescritos.

- [x] Inspecionar protótipo, preservar versão original em commit local e iniciar repositório.
- [x] Empacotar CLI, configurar ambiente reproduzível e modelo de resultados.
- [x] Implementar DNS, TCP, HTTP, TLS, ping, Nmap e teste TCP de saída para endpoint controlado.
- [x] Implementar relatórios JSON/HTML, políticas e comparação de coletas.
- [x] Implementar inventário Docker/nftables e plano/aplicação/retorno do proxy; ensaiar HTTP e HTTPS em NPM 2.15.1 real.
- [x] Validar testes de unidade, integração de rede local, laboratório e instalação limpa.
- [x] Preparar pacote, documentos do IFBA e instrumentos de avaliação; atualizar vault.

Validação concluída: 74 testes passaram em macOS e Linux, lint/formatação passaram, instalação offline foi executada em Linux Python 3.12 e o NPM 2.15.1 foi ensaiado localmente com HTTP, HTTPS por CA privada, comparação, idempotência e retorno. A verificação visual do HTML passou em desktop e mobile, sem scripts ou requisições externas. A cobertura medida foi 80%; os limites estão em `docs/VALIDACAO.md`.

Dependências externas ainda abertas: acesso/autorização IFBA, domínio, API real do proxy, critérios acadêmicos e participantes. Resultados de laboratório não representam o servidor institucional.
