# 推送采集脚本

管理端提供 `POST /admin/api/scripts/push`。推送成功后，采集器会按服务进程的权限运行 Python 代码。只允许可信的管理员和发布任务使用，脚本没有独立沙箱。不要把口令写入脚本、URL 或仓库。

## 用命令行推送

在推送端安装 `requests`，然后从项目根目录执行。客户端读取环境变量 `ADMIN_TOKEN`，没有设置时会提示输入。

```sh
python tools/push_script.py example.py --server https://pool.example.com
```

使用 HTTPS 反向代理时，将对应域名加入服务端的 `ADMIN_HOSTS`，以逗号分隔，保留原有本机地址。代理需要转发原始 Host 和 Authorization。服务默认只监听本机。已有 SSH 访问权限时，也可以在推送端建立隧道，无需修改服务器监听地址。

```sh
ssh -N -L 127.0.0.1:18000:127.0.0.1:8000 user@server
```

然后在另一个终端执行以下命令。

```sh
python tools/push_script.py example.py --server http://127.0.0.1:18000
```

保存成功响应中的 `revision`。要发布不同内容时，用上一次返回的版本号替换下面的占位符。

```sh
python tools/push_script.py example.py --server https://pool.example.com --revision CURRENT_REVISION
```

## 直接调用 HTTP 接口

```http
POST /admin/api/scripts/push HTTP/1.1
Host: pool.example.com
Authorization: Bearer <ADMIN_TOKEN>
Content-Type: application/json

{"name":"example.py","text":"# 在此填写你的采集脚本，每行输出一条 JSON 代理记录\n"}
```

- `name` 是文件名，正文部分以小写字母或数字开头，可使用小写字母、数字、下划线和连字符，最长 63 个字符，扩展名为 `.py`。
- `text` 是完整 UTF-8 Python 源码，最多 128 KiB。接口不接收远程下载地址、执行命令或任意文件路径。
- `revision` 用于覆盖已有版本。也可以通过带相同鉴权的 `GET /admin/api/scripts/custom/example.py` 查询。

成功返回 HTTP 200，包含 `name`、`revision`、关联来源名列表 `sources`、新建的来源名 `added`（未新增时为 `null`）、`enabled: true` 和 `message`。

脚本落在 `data/scripts/`。新来源默认每 30 分钟执行一次，超时 60 秒。推送会启用引用该脚本的来源，已配置的频率和超时保持不变。首次推送、更新内容或恢复启用后会安排下一轮采集。相同内容重推不会重复创建来源或重置已启用来源的调度。返回成功表示已保存并启用，采集结果请在管理端的「来源」里查看。

口令无效返回 401，Host 未获允许返回 403，脚本名或语法不合法返回 400，版本冲突或脚本正在运行时更换内容返回 409。遇到 409 请先核对服务器版本和运行状态。
