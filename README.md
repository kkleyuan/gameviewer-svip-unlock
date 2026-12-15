# GameViewer 4.51.0.7252 SVIP 解锁方案

网易 UU 远程（GameViewer）4.51.0.7252 客户端侧 SVIP 显示与功能权益解锁。

- 目标文件：`bin\GameViewer.exe`
- 版本：`4.51.0.7252`
- SHA-256：`ed9461080308db61af98ad886fceac776b411994cb4159183a82709adbade4eb`
- 结果：17/17 补丁生效；界面显示 SVIP；`EvaluateFeatureEnabled` 对免费/无权益决策返回 `allowed=1`；码率上限 1 GB/s；文件传输限速器已旁路（全速）；文件传输与终端的会员提示已关闭。

详细原理、补丁表与验证记录见 [方案.md](方案.md)。

## 快速使用

```bat
python patch_v451.py check  "D:\Program Files\Netease\GameViewer\bin\GameViewer.exe"
python patch_v451.py apply  "D:\Program Files\Netease\GameViewer\bin\GameViewer.exe"
python patch_v451.py revert "D:\Program Files\Netease\GameViewer\bin\GameViewer.exe"
```

应用时自动备份为 `GameViewer.exe.vipbak`。

## 运行中验收

```bat
python verify_features_v451.py
```

验收项：17 处补丁字节、`GetMemberType`、`GetMemberDisplayStatus`、码率上限、帧率/画质比较器、`EvaluateFeatureEnabled` 合成决策、文件传输/终端会员提示抑制、文件传输限速器旁路。

## 文件

- [方案.md](方案.md)：完整技术方案与补丁表。
- [patch_v451.py](patch_v451.py)：静态补丁器。
- [verify_features_v451.py](verify_features_v451.py)：功能级验收脚本。
- [selftest_v451.py](selftest_v451.py)：基础 getter 自测。
- [new_acct6.png](new_acct6.png)：SVIP 面板截图。

## 说明

只修改客户端本地判定逻辑；会员中心服务端订单状态、网页文案和云端线路仍由服务端决定。客户端升级后需按方案中的字符串锚点重新定位 RVA。

