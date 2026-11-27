# API HUB

Plataforma central para registrar e administrar APIs de múltiplos projetos.

## Recursos implementados

- Cadastro, listagem, atualização e exclusão de projetos.
- Registro e listagem de definições de API por projeto.
- Criação de API Keys aleatórias; somente o hash SHA-256 é persistido.
- Revogação de chaves.
- PostgreSQL em produção e SQLite para desenvolvimento local.
- Documentação OpenAPI/Swagger automática.
- Health check em `/health`.

> Segurança: o painel administrativo exige o cabeçalho `X-Admin-Token`. Configure `API_HUB_ADMIN_TOKEN` com um segredo forte. Nunca publique esse valor nem coloque-o no frontend.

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
