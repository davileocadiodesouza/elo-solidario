# Elo Solidário

Sistema web para ONGs gerenciarem **campanhas de arrecadação, doações e voluntários**. Projeto de Extensão em Software Fullstack (Ciência da Computação).

## Problema
ONGs pequenas controlam doações em planilhas e mensagens soltas, sem saber quanto falta para a meta de cada campanha nem quem se voluntariou. O Elo Solidário centraliza tudo.

## Tecnologias
- **Front-end:** HTML, CSS e JavaScript puro (SPA com rotas por hash)
- **Back-end:** Node.js 22.5+ (módulo `http`, sem frameworks)
- **Banco de dados:** SQLite (`node:sqlite`), com chaves estrangeiras e relação N:N
- **Segurança:** senhas com scrypt, autenticação JWT (HS256), papéis admin/voluntário, consultas parametrizadas (anti SQL injection), escape de HTML (anti XSS), validação no servidor

## Como rodar
```bash
node -v        # precisa ser 22.5 ou maior
npm start      # abre em http://localhost:3000
```
Login administrador: `admin@elo.org` / `admin123`. Quem cria conta vira voluntário.

## Recursos
Login e cadastro; CRUD de campanhas, doações e voluntários; relacionamento campanha→doações (1:N) e voluntários↔campanhas (N:N); busca, filtros e paginação; painel com totais e progresso das metas; exportação de doações em CSV; validações com mensagens claras.

## API
`POST /api/auth/login|register` · `GET /api/dashboard` · `GET|POST /api/{campanhas|doacoes|voluntarios}` · `PUT|DELETE /api/{recurso}/:id` · `POST /api/campanhas/:id/participar`
