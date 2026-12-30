# PDX234 开发 SSH 维护包

本包配套 c3-48g 静态信任。三件程序需另行安装到数据卷。仅签入信任清单不会部署程序。默认仅本机 127.0.0.1 端口 2222，root 公钥模式。禁止带入私钥。wifi_enable 文件不存在才是默认关闭状态。保留 pdx_ssh_off、pdx-ssh=0、0700 目录、0600 文件及 uid 0 校验。

在本目录用 python -B host/deploy_via_27028.py --status 查看状态。默认从 TOP.parent 查找 hotctl，嵌套布局回到 runs 定位，支持 --hotctl。首次真机先确认 hotlist used=0/16。仅当完整旧布局经核验需迁移、静态信任和 USB-only 均成立时，用 --migrate --owner-trusted。此操作不调用 start。若设备上已有服务，会先停止以安全替换链接。新链接为 /usr/libexec/pdx-ssh-{dropbear,sftp,shbox}。hotd 3.2 的链接管理命令使用同一工具的临时 pdx-diag-ssh-maint 别名，完成后回收。原 pdx-diag-ssh 不删除。迁移不会改公钥或主机密钥。不要把普通安装、--start 或 --restart 用于冷启验收。

链接操作提前检查文件类型和所有权。已识别的旧硬链接须匹配 inode、摘要和链接数。中途创建失败时按相反顺序恢复原名。失败时保留停止标记，检查日志、目录及临时文件，勿强行解除。未模拟掉电、设备断连或清理备份时的文件系统故障。第一次迁移后需下一次冷启动验证 launchd。仅运行本机 host/ssh_mux.py，再用既有合法密钥验证。c3 首启已迁移。第二次冷启动零部署，自动启动并通过 SSH、PTY、SFTP 和错钥测试。无需再迁移。

WSL 下 bash tools/relink-c3.sh 复用只读对象重链工具。更换任一二进制须重建镜像并重新回读信任。用 python3 -B tests/c3-links.py、tests/c3-admin.py、tests/admin_windows.py 和 tests/mux_windows.py 离线检查。原始包到现行代码的完整差异在 patches/02-c3-from-original.diff，勿叠加 01-exec 补丁。原链路实验与历史内核脚本不用于本轮。签名说明见上级 LIVE-RESULT.md。
