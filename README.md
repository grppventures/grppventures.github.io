# Portal GRPP Ventures

Página inicial das ferramentas internas (dashboards, RH, financeiro). Cada pessoa entra com e-mail e senha e vê só o que foi liberado para ela.

- Portal: https://grppventures.github.io/
- Painel admin: https://grppventures.github.io/admin/
- Configuração inicial (uma vez só): https://grppventures.github.io/admin/?configurar

## Como a segurança funciona

O repositório é público, mas nada aqui é legível sem senha:

- `u/<id>.json`: um arquivo por pessoa. O `<id>` é um hash do e-mail.
- Dentro de cada arquivo fica a lista de ferramentas da pessoa, com os links completos (inclusive a chave depois do `#`), cifrada com AES-256-GCM.
- A chave dessa lista fica cifrada com a senha da pessoa (PBKDF2-SHA256, 600 mil iterações).
- Os administradores têm, dentro do próprio arquivo cifrado, o cadastro completo e o token do GitHub, que o painel usa para publicar.

## Não edite à mão

Os arquivos em `u/` são gerados pelo painel admin. Para mudar acessos, use o painel e clique em **Publicar**.
