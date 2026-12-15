# Cyberpunk 交互入场 v2

将整个文件夹解压在同一个目录中，用本地 HTTP 服务运行：

```powershell
python -m http.server 8000
```

打开 http://localhost:8000/ 。也可部署在已有的 Web 项目中。

## 播放行为

- 进入页面：自动播放 intro.mp4（9.967 秒）。
- 不操作：进入 idle.mp4（1.867 秒）并重复循环。
- 任意时间按 Space 或点击继续：立即停止入场/循环，播放 outro.mp4（1.033 秒）。
- 退场结束：自动进入下一幕；未配置真实视频时展示 CSS 骇入风格动画占位。
- 连按或长按 Space 不会重复播放 outro。

## 接入下一段素材

将真实视频放入此目录，例如 next.mp4，修改 index.html 中：

```js
const NEXT_VIDEO_SRC = './next.mp4';
```

它会在页面初始化时预加载，在退场结束时自动播放。

若由现有前端应用接管下一幕，保留 `NEXT_VIDEO_SRC = ''`，将 `SHOW_DEMO_NEXT = false`，监听事件：

```js
window.addEventListener('intro:complete', () => {
  // 在此处启动应用自己的过渡动画或路由。
});
```

配置真实下一段视频时，`next:complete` 在该视频结束时触发。

## 注意

视频保持原有三段素材不变。提前跳过入场会直接切至退场的起始帧，因此可能有可见的画面跳变。浏览器首次解码、网络速度及自动播放策略也会影响视频切换的实际延迟。真实下一段视频未附带。
