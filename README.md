# API HUB

**Versão da API: 1.2.0**  
**Especificação OpenAPI: 3.1.0 (gerada nativamente pelo FastAPI).**

Plataforma central para registrar e administrar APIs de múltiplos projetos.

## Recursos implementados

- Cadastro, listagem, atualização e exclusão de projetos.
- Registro e listagem de definições de API por projeto.
- Criação de API Keys aleatórias; somente o hash SHA-256 é persistido.
- Revogação de chaves.
- PostgreSQL em produção e SQLite para desenvolvimento local.
- Documentação OpenAPI/Swagger automática.
- Health check em `/health`.\n- Conexão OAuth 2.0 de uma conta Google central, com PKCE, state de uso único e tokens criptografados.

> Segurança: o painel administrativo exige o cabeçalho `X-Admin-Token`. Configure `API_HUB_ADMIN_TOKEN` com um segredo forte. Nunca publique esse valor nem coloque-o no frontend.

## Testes automatizados

Os testes cobrem autenticação administrativa, ciclo de vida dos projetos, cadastro/exclusão de APIs e criação/listagem/revogação de chaves, usando banco SQLite isolado.

```bash
pip install -r requirements-dev.txt
pytest -q
```

O deploy executa essa suíte antes de iniciar o serviço. A especificação permanece em OpenAPI 3.1.0 porque é a versão que o FastAPI gera nativamente; apenas trocar o rótulo para 3.2.1 seria uma declaração enganosa sem suporte nativo e validação específica.

## Executar localmente

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export API_HUB_ADMIN_TOKEN='troque-por-um-segredo-forte'
uvicorn main:app --reload
```

Abra `http://127.0.0.1:8000/docs`.

## Publicar no Render

1. No Render, escolha **New + → Blueprint**.
2. Conecte este repositório e selecione a branch `main`.
3. Revise o Blueprint `render.yaml` e confirme a criação do serviço e do PostgreSQL.
4. O Render gera `API_HUB_ADMIN_TOKEN` automaticamente. Guarde-o nos Environment Variables/Secret Files e não compartilhe publicamente.
5. Após o deploy, valide `/health` e `/docs`.

## Rotas administrativas

Todas exigem `X-Admin-Token`:

- `GET/POST /v1/projects`
- `PATCH/DELETE /v1/projects/{project_id}`
- `GET/POST /v1/projects/{project_id}/apis`
- `DELETE /v1/apis/{api_id}`
- `GET/POST /v1/projects/{project_id}/keys`
- `PATCH /v1/keys/{key_id}/revoke`

## Limite atual

As definições de endpoints são metadados administrativos; este primeiro backend ainda não executa código arbitrário nem publica rotas dinâmicas criadas pelo painel. Isso será desenvolvido em uma camada isolada, com validação e controles de segurança, antes de oferecer execução de APIs personalizadas.


## Conexão de uma conta Google

A integração conecta uma única conta Google central ao backend. Ela solicita identidade básica e escopo YouTube somente leitura. **Isso não fornece uma API oficial para baixar qualquer vídeo do YouTube nem contorna bloqueios, restrições regionais ou controles da plataforma.**

Configure no serviço Render, em Environment:

- `GOOGLE_CLIENT_ID`: Client ID OAuth do tipo aplicação Web criado no Google Cloud.
- `GOOGLE_CLIENT_SECRET`: segredo do cliente OAuth (somente no ambiente do servidor).
- `GOOGLE_REDIRECT_URI`: `https://api-hub-lwnq.onrender.com/v1/google/callback` (adicione exatamente este endereço também em Authorized redirect URIs no Google Cloud).
- `GOOGLE_TOKEN_ENCRYPTION_KEY`: chave Fernet exclusiva para criptografar tokens. Gere localmente com `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"` e cole o resultado diretamente no campo secreto do Render. Não envie essa chave pelo chat nem faça commit dela.

Mantenha o consentimento OAuth configurado no Google Cloud e adicione a conta como test user caso a tela de consentimento esteja em modo de teste. Em modo de teste, o Google pode limitar a validade dos refresh tokens.

Todas as rotas administrativas abaixo exigem `X-Admin-Token`:

- `POST /v1/google/connect`: cria um fluxo de autorização de 10 minutos e retorna a URL oficial do Google. Abra essa URL no navegador e autorize a conta.
- `GET /v1/google/callback`: callback público protegido por state de uso único e PKCE; grava tokens criptografados e nunca os devolve.
- `GET /v1/google/status`: mostra somente estado e e-mail conectado.
- `POST /v1/google/refresh`: renova a autorização quando necessário.
- `DELETE /v1/google/disconnect`: solicita revogação ao Google e remove as credenciais locais.

A chave de criptografia é obrigatória para conectar, renovar ou desconectar. Guarde-a com segurança e mantenha backup: perder essa chave impede decifrar a autorização armazenada. O callback só poderá ser validado de ponta a ponta depois de configurar as credenciais OAuth reais no Google Cloud e no Render.

## Contas MEDIABOX (autenticação central)

O API HUB também fornece autenticação de contas para aplicações clientes, sem expor o token administrativo:
- `POST /v1/auth/register`: cria uma conta por e-mail e senha (mínimo de 10 caracteres) e inicia a sessão.
- `POST /v1/auth/login`: autentica e emite um token Bearer aleatório.
- `GET /v1/auth/me`: retorna o perfil da conta autenticada.
- `POST /v1/auth/logout`: revoga a sessão atual.

As senhas são armazenadas com PBKDF2-HMAC-SHA256 e salt individual. Os tokens completos são mostrados somente na criação; o banco armazena apenas o hash SHA-256. Sessões expiram em 30 dias e podem ser revogadas. Essas rotas de conta são independentes do cabeçalho administrativo `X-Admin-Token`.
