# SAST 候选清单

- 原始扫描文件：`jeecg-semgrep.json`
- 命中总数：**34**
- 优先复核：**0** ｜ 待判断：**30** ｜ 大概率误报：**1** ｜ 无法分析：**3**
- ⚠️ 源码不可读：**7** 条（路径对不上，这些条目无法判断，不等于安全）

> 判据：sink 前 15 行内是否出现类型转换 / 转义 / 白名单 / 权限注解。
> 出现 → 降为「大概率误报」；sink 行本身是字符串拼接 → 升为「优先复核」。
> **本清单是候选，不是结论。每一条都必须人工读源码确认。**

## ② 待判断（上下文不足）

| # | 类别 | 位置 | 代码片段 | 已见过滤器 |
|---|---|---|---|---|
| 1 | command-injection | `check_jeecgenv.py:10` | `result = subprocess.run(cmd, shell=True, check=False,` | — |
| 2 | crypto | `Md5Util.java:36` | `MessageDigest md = MessageDigest.getInstance("MD5");` | — |
| 3 | crypto | `CasServiceUtil.java:99` | `SSLContext ctx = SSLContext.getInstance("TLS");` | — |
| 4 | crypto | `ApiAuthFilter.java:395` | `MessageDigest md = MessageDigest.getInstance("MD5");` | — |
| 5 | crypto | `ExecutorRouteConsistentHash.java:36` | `md5 = MessageDigest.getInstance("MD5");` | — |
| 6 | other | `AesEncryptUtil.java:22` | `Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");` | — |
| 7 | other | `echarts-wordcloud.js:15402` | `window.postMessage(message + id.toString(36), '*');` | — |
| 8 | other | `ThirdLoginController.java:515` | `@ResponseBody` | — |
| 9 | other | `ThirdLoginController.java:729` | `@ResponseBody` | — |
| 10 | other | `Dockerfile:24` | `` | — |
| 11 | other | `Dockerfile:21` | `` | — |
| 12 | other | `Dockerfile:21` | `` | — |
| 13 | other | `Dockerfile:21` | `` | — |
| 14 | other | `Dockerfile:21` | `` | — |
| 15 | other | `Dockerfile:21` | `` | — |
| 16 | other | `ParamFlowRuleController.java:114` | `entity.getRule().setResource(entity.getResource().trim());` | — |
| 17 | other | `FlowControllerV2.java:152` | `entity.setResource(entity.getResource().trim());` | — |
| 18 | other | `Dockerfile:20` | `` | — |
| 19 | other | `.npmrc:1` | `shamefully-hoist=true` | — |
| 20 | other | `useDragNotice.ts:162` | `targetIframe.contentWindow.postMessage({ reload: true }, '*');` | — |
| 21 | other | `useBigScreenBridge.ts:39` | `win.postMessage(` | — |
| 22 | path-traversal | `CommonController.java:204` | `File file = new File(filePath);` | — |
| 23 | path-traversal | `CommonController.java:216` | `try (InputStream inputStream = new BufferedInputStream(new FileInputStream(file));` | — |
| 24 | sqli | `DynamicDBUtil.java:152` | `effectCount = jdbcTemplate.update(sql);` | — |
| 25 | sqli | `DynamicDBUtil.java:154` | `effectCount = jdbcTemplate.update(sql, param);` | — |
| 26 | sqli | `DynamicDBUtil.java:245` | `list = jdbcTemplate.queryForList(sql);` | — |
| 27 | sqli | `DynamicDBUtil.java:247` | `list = jdbcTemplate.queryForList(sql, param);` | — |
| 28 | sqli | `DynamicDBUtil.java:309` | `list = jdbcTemplate.queryForList(sql, clazz);` | — |
| 29 | sqli | `DynamicDBUtil.java:311` | `list = jdbcTemplate.queryForList(sql, clazz, param);` | — |
| 30 | xxe | `XmlUtils.java:60` | `return factory.newDocumentBuilder().parse(new InputSource(new StringReader(xml)));` | — |

## ③ 大概率误报（前面有过滤器）

| # | 类别 | 位置 | 代码片段 | 已见过滤器 |
|---|---|---|---|---|
| 1 | other | `GatewayFlowRuleController.java:112` | `String resource = reqVo.getResource();` | contains( |

## ④ 无法分析（压缩/单行文件）

| # | 类别 | 位置 | 代码片段 | 已见过滤器 |
|---|---|---|---|---|
| 1 | other | `open-jssdk.es.js:1` | `var e={658:function(e,t,n){function r(e){return r="function"==typeof Symbol&&"symbol"==typ` | — |
| 2 | other | `open-jssdk.es.js:1` | `var e={658:function(e,t,n){function r(e){return r="function"==typeof Symbol&&"symbol"==typ` | — |
| 3 | other | `open-jssdk.es.js:1` | `var e={658:function(e,t,n){function r(e){return r="function"==typeof Symbol&&"symbol"==typ` | — |
