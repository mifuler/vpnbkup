# vpnbkup

私人只读文本查看器。认证成功后仅显示两个文本框和三个按钮。刷新、返回缓存页面或解锁满五分钟后自动清空界面。转换在浏览器完成，不上传。

## 准备加密包

在仓库之外的本地目录创建 `vault.txt`，推荐 UTF-8；再生成 `totp.txt`：

```sh
python -c 'import base64,secrets; print("\n".join(base64.b32encode(secrets.token_bytes(32)).decode().rstrip("=") for _ in range(2)))' > totp.txt
```

把两行密钥分别录入验证器（TOTP、SHA-1、6 位、30 秒）。保存两份密钥的安全备份。另生成一个 32 字符随机压缩包密码：

```sh
python -c 'import secrets,string; print("".join(secrets.choice(string.ascii_letters+string.digits) for _ in range(32)))'
```

使用 7-Zip 创建压缩包（`7zz` 或 `7z`，按实际安装选择），输入刚生成的密码：

```sh
7z a -t7z -mhe=on -p vault.7z vault.txt totp.txt
```

压缩包根目录必须只有这两个文件，每个不超过 2 MiB。检查 7-Zip 是否确实要求密码才能列出文件名。只将 `vault.7z` 放入仓库；不要提交任何明文凭据。更新内容时在仓库之外新建压缩包后替换，避免保留旧成员。

## Render

- Web Service / Python / Free
- Build Command: `pip install -r requirements.txt`
- Start Command: `gunicorn --workers 1 --threads 1 --bind 0.0.0.0:$PORT app:app`
- Environment: `VAULT_PASSWORD`（32字符压缩包密码）、`LOGIN_PASSWORD`（独立强密码）
- Auto-Deploy: Off

启动时从加密包解密至内存。没有配置环境变量或加密包时，启动失败。登录输入固定密码或两个无序 TOTP（12位数字，允许空格分隔）。时间容差 ±30 秒。全站连续失败5次锁定5分钟，成功使用的 TOTP 时间步不可再次使用。单 worker 重启会清空限流与防重放状态；全局锁定也可能被访客用于拒绝服务。五分钟锁定不能撤回已经交付给浏览器的内容或剪贴板。不要复用登录密码。编码识别可能存在歧义，优先用 UTF-8。


压缩包允许嵌套目录及其他文件。递归查找 `vault.txt` 和 `totp.txt`，同名时优先选择目录层级最浅的文件；同层级按压缩包成员顺序取第一个。仅将选中的两个文件解压到内存。
