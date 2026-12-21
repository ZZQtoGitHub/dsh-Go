# fork 签名密钥（ZZQtoGitHub/dsh-Go 共存版）

- 包名：`io.github.ccch1mneyyy.dsh_app.test`（DSH Go 测试；与上游官方版签名不同、互不升级）
- 证书 SHA-256：`E026A86D479F08138D01578F4DBE4B4BF0C28EBE6F16BD6A5500A2F120E5E9B7`
- `dsh-go-release-v2.jks`：JKS，alias `dsh-go`，RSA 4096 / SHA384withRSA，有效期 2026-12-14 → 2056-12-06
- `dsh-go-release-v2-secrets.txt`：keystore / key 口令

## 解密

口令 = **本 fork（ZZQtoGitHub/dsh-Go）对应 PAT 的末 12 位**（仅取字符本身）。

```bash
openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -md sha256 \
  -in dsh-go-signing.tar.gz.enc -out dsh-go-signing.tar.gz
tar xzf dsh-go-signing.tar.gz
```

算法：AES-256-CBC，PBKDF2-HMAC-SHA256，600000 次迭代，随机 salt（OpenSSL `Salted__` 头）。
