**语言/Language**: [简体中文](update.md) | [English](update_EN.md)

### V1.0.13
新增:
- 新增配置与规则分离：工作区双文件 config.toml(个人配置) + rules.toml(规则库)，旧版单文件自动拆分迁移(保留备份)
- 新增规则库显式删除影子表 [__removed__]：列表填元素原文、字典填子键名即可删除工具托管默认项，拼错启动即提示
- 新增AI语义复核与多模态资产理解：多provider双协议适配、本地模型优先、api_key支持${ENV_VAR}、故障自动降级，图片送vision、音频转写，结论回写三格式报告
- 新增init引导式配置命令：非规则层分步向导、写回前自动备份、AI provider向导与连通性测试
- 新增AI Agent模式(--agent)：默认不嗅探(需 --allow-sniffer + --scope 双闸才放行)、拒绝--unpack、英文输出、结果目录隔离、语义化退出码、--redact三级脱敏、json-only纯JSON输出、总超时、MD5断点续扫
- 新增MCP Server(stdio)：scan_app/scan_web按标准协议暴露，内部复用--agent安全默认
- 新增ai_verify配置节(enabled/provider多实例/granularity/资产预算)

修复:

- 修复Agent模式退出码被守护线程吞掉、json-only stdout漏明文、启动日志污染stdout、断点续扫报告空壳
- 修复报告体量失控：逐文件归集重置、每值文件清单封顶20条、域名清单增加形态校验
- 修复脱敏四出口口径不闭环：other桶裸串、txt明细、xlsx Details/AI_Verdict、ai_assets摘要统一走redact_detail_value
- 修复实战反馈第五批：iOS 32/64位cryptid读取窗口、fix_magic dex版本门控与写回二次校验、-p零命中警告、_file_md5异常兜底、init向导非法输入崩溃与回车误判取消
- 修复实战反馈第六批：updater漏拦组播/未指定/保留段且local_ok只声明不读取、原子写放宽目标权限位、33处裸print绕过stdout切流与i18n、模板在出口处渲染使目录条目失效、向导备份同秒撞名丢档
- 修复P-5 dex直提URL/域名覆盖回归：裸行产物改为整行扫描(判定收在单个可复用方法)，实测同一银行dex六桶资产形态与baksmali逐项相等且快约6倍，默认恢复直提
- 修复嗅探对端/本地地址恒空：读完响应体前摘sock引用取实测地址，取不到退回DNS并标注"(解析所得,非实测)"，嗅探行新增第10列Local IP
- 修复frida自动供给越权改环境：存在即放行、版本漂移只报不覆盖、只补装缺失的那件，新增APPINFO_SKIP_FRIDA_INSTALL显式闸
- 修复深度审计确认缺陷：嗅探逐跳复校--scope清单并拦十进制/十六进制IP编码(此前302可跳出清单、2130706433可打到本机回环)、iOS资源门极性写反(默认漏扫plist/js/xml/html)、断点续扫缓存按redact遮蔽且配对不再错位、脱敏就地改写导致四出口同值不同指纹、无产出静默exit 0改为报错(码1)、超时后回收apktool/baksmali子进程、fix_axml补路径穿越门与原子写回、[headers]/[data]不再丢int/bool/数组、15条裸英文提示入i18n目录
- 修复低优先残留：out裁剪stat竞态会让启动直接失败、迁移回写丢config_version致每次启动重复迁移、isdigit收上标数字后int()崩溃、下载中途失败残留暂存文件、AK规则每文件×每规则重复编译(改线程内预编译，坏正则点名丢弃不再打死线程)、dex摘要句柄未闭；删死代码(robocopy清理分支/machine2bits/重复样本名/失效parsed.pop/web_task可变类属性)；另9条在出口处.format的用户可见消息入i18n目录
- 修复第三轮审计确认缺陷：default_config缺import os使legacy config.py→TOML迁移每次必炸(旧设置被静默替换且永不重试)、控制字符让report.xlsx整份丢失(样本正文/远端title/模型文本三条通道都能触发)、init在规则仍写在config.toml的旧工作区会删掉用户规则、--unpack脱出的dex从未进扫描队列(frida-dexdump不带-o)、Android资产只认smali/js/xml致assets的json/html与res/raw全漏扫
- 修复配置合并与序列化：rules.toml并入收敛到单一merge_rules_into(列表并集、__removed__按子键并集；此前浅覆盖会丢规则侧新增与删除)、含换行/制表符的值写出非法TOML(下次启动静默回落内置配置)、顶层int/bool标量TypeError、__removed__写成标量被按字符炸开且删除静默失效

- 修复包名与代码路径不一致被当成壳信号：未加壳样本(如FunDex)不再报两条疑似壳并提示“结果可能不完整”；不一致时仍跨厂商扫so/assets签名(命中才算确认)，未命中只提示并给出按代码路径筛选-p的命令
- 修复组件版本兜底提取张冠李戴：不再从组件路径下任意文件取第一个x.y.z串(实测无关常量0.8.7被当成fastjson版本并直接给出CVE结论)，只认同名类文件；version_field同时认smali的.field内联常量，取不到标“版本未提取到，人工核”
- 修复审计遗留小项：壳日志先渲染再进日志使翻译失效(中文环境一直显示英文模板)、LC_ALL=C.UTF-8被判成语种c而输出英文、iOS把探测过的每个文件名都记为应用标识、api_key提示模板带参调用会KeyError
- 修复断点续扫两处缺陷(发布前实测)：首扫无命中的文件被误报“旧缓存无命中记录、本报告不含这些文件”(每次正常续扫必现，现仅缺命中记录的旧格式缓存才提示)；回放的命中在缓存落盘时已脱敏、出口又脱一次致同一机密在续扫报告里拿到第二个指纹，hash档脱敏改为对自身产物幂等，续扫报告与首扫报告逐节一致
- 修复更新下载链路在线上不可用(发布前实测)：safe_urlopen禁自动重定向后urllib对302抛HTTPError而非返回响应，逐跳复验从未执行，任何带重定向的下载(更新包与frida-server)都以裸302失败，现从异常上取Location继续逐跳复验；发行域白名单补GitHub现役资产域release-assets.githubusercontent.com(objects.githubusercontent.com为旧域)，仍只登记具体主机

优化:

- 显式记账嗅探行整行豁免脱敏(网络侧观测而非样本机密)，注释与用例双重钉住
- 核心依赖补urllib3>=2,<3区间pin(实测地址列依赖urllib3 2.x)
- 更新链路下载统一走safe_urlopen：https + 发行域白名单 + 解析后IP边界 + 手动逐跳重定向
- 落盘全面原子化(工作区配置/报告/断点缓存/fix_magic写回)，logger重建前摘除旧FileHandler
- 新增输出出口守卫用例：全仓裸print站点与i18n模板登记一一对应
- out/改为每次运行独立子目录并自动裁剪，多实例并行不再互踩
- 单元测试套件改为本地自测件，不再随仓库与发版包分发
- txt嗅探明细不再截50行(与json/xlsx同量)，嗅探title改非贪婪并截512，嗅探序号在进度锁内取号避免重复
- 发布包MD5提取兼容大写十六进制，且只在单一zip发布包时从release body挂载哈希(asset对象无body字段，恒不命中的取法已删)
- AI向导的模型列表探测禁自动重定向(携带api_key的请求不再被跳转带出授权边界)
- AI复核异常不再赔上三份报告(base_task兜底 + content/priority/flows形状容错)；组件版本比较剥v前缀；域名桶折叠大小写与尾点；裸localhost:port归入回环桶并保留端口与adb reverse建议；json的credentials/pii/other补files_total与xlsx同口径
- iOS支持目录输入(逐个认Mach-O头)与非Payload根的IPA；同名不同路径的APK解到互不覆盖的独立目录；--unpack产物落out/unpacked/<包名>/并直接进扫描队列
- 仓库与发版包不再携带两个旧版frida-server备份(hexl-server-arm64/arm32.v1.0.9.bak，实为15.1.28，合计64 MiB)；现役hexl-server与frida pin同为17.18.0
- other桶在txt新增“其他命中”章节、xlsx新增Other工作表并补Summary计数(此前只有json有清单，概要里的计数无从核对)，脱敏与明细同口径

### V1.0.12
新增:
- 新增官方网站(独立仓库 AppInfoScanner-Site：双语文档站/下载中心/广告位，blog.52zhuanke.cn/AppInfoScanner-Site)与赞助入口(FUNDING.yml)、负责任披露政策(SECURITY.md)；README 双语补官网链接并修正嗅探示例旧参数口径
- 新增组件聚合与宿主归属报告：同组件多副本按宿主SDK归组去重(听云/银联等内嵌副本定位)，组件明细升级为 组件/宿主/版本/结论 四列(json/txt/xlsx同步)，无版本条目标注"版本未提取到，人工核"
- 新增PII规则三条：港澳通行证(C/H/M+8裸形态+关键词锚定双形态)、驾驶证(证号/档案编号，关键词锚定)、信用卡(Visa/Mastercard/Amex/JCB/银联品牌前缀+Luhn校验，与银行卡合桶)
- 新增疑似对称密钥启发式(SecretKeySpec紧邻16/24/32字节可打印常量的低置信标注，声明无前缀密钥盲区)
- 新增Email顶级域白名单(离线内置gTLD+ccTLD，过滤%s@2x.png类模板串误报)
- 新增component_hosts(组件宿主映射)与pii_test_paths(测试向量路径降权)配置键
- 新增dex二进制字符串直提模式(默认开启，秒级完成，可配置回退baksmali获取组件路径上下文)

修复:
- 修复实战反馈批次：报告 tool_version 误显 v1.0.10(改读程序版本)；Authorization_Header 跨行拼接假凭据(\\s 收窄为空格/制表符)；港澳通行证裸形态误报 ARM 立即数(限大写字母)；USCC 全hex串即使过校验位也拒绝；同值 PII 带标注/不带标注双条目归并；dex 直提模式因 URL 覆盖回归默认回退 baksmali
- 修复壳门控误拦--prefer-dump与--unpack成功/失败降级路径(显式脱壳功能首次端到端可用)；疑似未确认壳降级为警告继续扫描
- 修复frida作为普通扫描硬前置的问题(仅--unpack需要)；--scope清单读取失败改为拒止一切嗅探
- 修复OID伪版本被当作组件版本号的问题(1.2.840.*等前缀过滤+语义校验，撤回假"安全"结论)
- 修复数字类PII内嵌于hex/base64字符串的整类误报(全证件族完全匹配边界：身份证/护照/通行证/驾驶证/手机号/银行卡/信用卡/USCC/IMEI/QQ等)
- 修复test_provision环境依赖导致的套件红(mock隔离find_spec，红绿与本机安装无关)
- 修复目录输入任务名截断(com.nbbank_dex不再截成com)

优化:
- 优化壳检测输出流(厂商签名确认后抑制疑似行，prefer-dump场景静默过程日志)
- 优化非tty场景进度输出(后台/重定向按块打印，替代不可见的\r单行刷新)
- 优化PII测试向量纵深(路径降权config化覆盖全部PII类型+邻域启发式上下文标注)
- 优化依赖分层(frida三件套拆至requirements-unpack.txt，基础扫描不再强制安装)

### V1.0.11
新增:
- 新增 --unpack 选项显式开启脱壳(默认仅提示不动设备，防止破坏渗透现场)
- 新增 --prefer-dump 选项直接扫描已有脱壳产物目录
- 新增 --sniffer/--no-sniffer 选项(默认关闭嗅探，显式开启)
- 新增 --scope 授权域名清单文件(仅对名单内域名发起嗅探)
- 新增组件版本提取(fastjson/bcprov/log4j)，对照CVE影响范围给出受影响/安全结论
- 新增中间产物占用报告(扫描结束报告out/大小及清理命令)
- 新增凭据检测规则库扩充至56规则集(新增AI服务密钥/国内SDK/数据库连接串/地图密钥等)
- 新增PII检测规则库扩充至14规则集(新增护照/VIN/IMEI/国际手机/中文地址)
- 新增dex反编译部分成功降级(baksmali返回非零但有产物时继续扫描)
- 新增自动更新机制(update子命令: 检测GitHub Release/下载/MD5校验/工具版本管理)
- 新增配置格式版本管理(config_version字段，跨版本自动迁移)
- 新增扫描性能优化(PII触发预判+AK/SK前缀分桶，纯代码文件提速79%)
- 新增配置深合并(规则库跨版本升级时新增规则自动保留，用户自定义优先)

修复:
- 修复frida环境检测误报(venv部署下which查PATH必失败，改用find_spec检测Python模块)
- 修复PII规则被密码学测试向量打穿(内置BC/JDK/HMAC测试向量黑名单+按路径降权标注)
- 修复USCC误报(增加首位部门码+次位机构类别码格式校验，拒绝hex串)
- 修复旧版config.toml覆盖新增规则的问题(单层覆盖改为深合并)
- 修复baksmali因依赖错误返回非零导致已产出smali被丢弃的问题

优化:
- 优化脱壳流程: 全阶段120秒超时(防反调试无限等待)，失败降级到壳payload静态扫描
- 优化日志目录: 跟随 -o 输出目录(无 -o 时回退工作区)，stdout强制flush

### V1.0.10
新增:
- 新增用户工作区，首次运行自动部署配置与工具到 ~/Documents/AppInfoScanner
- 新增TOML工作区配置(config.toml)，旧版config.py自动迁移
- 新增敏感凭据检测(AK/SK 24规则集)与个人/企业敏感信息检测(9规则集，身份证/统一信用代码带校验位)
- 新增敏感权限检测(Android 49项/iOS 22项，附中文风险说明)与组件识别(Android 20项/iOS 22项，附CVE说明)
- 新增统一加固特征库(39厂商)，三路壳检测(application类名/文件签名/包名缺失)
- 新增多协议/IPv4(带端口)/IPv6/本地回环服务(127.0.0.1+端口)提取，自动生成adb reverse抓包建议
- 新增结构化报告(report.json/txt/xlsx)与集中任务日志(logs/，保留最新20个)
- 新增macOS/Linux工具链自动安装(Java/adb/frida)与frida版本一致性管理(frida三件套显式锁定)
- 新增多语言支持(中英双语，APPINFO_LANG环境变量)与单元测试套件(59项)

修复:
- 修复apktool 3.x反编译失败与baksmali输出目录错误
- 修复macOS下strings漏取约90%字符串的问题
- 修复目录级web扫描崩溃、损坏APK/IPA裸报错与dex反编译产物落错位置
- 修复壳检测Flutter应用误报、0.0.0.0误杀同形IP与manifest权限贪婪匹配
- 修复嗅探链路未定义变量、扫描线程队列竞态、历史文件判存错误与脱壳流程exit()绕过异常处理

优化:
- 优化路径拼接与外部命令为官方写法(os.path.join/subprocess参数列表)
- 优化公共域名为两级过滤(126条后缀表)并跳过内网地址嗅探
- 优化控制台输出(降噪/单行进度/[!]敏感前缀)与历史域名正则转义

### V1.0.9
- 更新apktool为最新版本
- 优化部分环节流程
- 修复excle文件导出时超时行数限制
- 修复脚本执行时卡顿的问题
- 修复Mac下Playload文件权限不足的问题

### V1.0.8
- 添加AK和SK的检测
- 添加检测规则提交入口
- 添加.gitignore文件
- 优化txt结果集输出方式
- 修复目录中包含空格无法解析的问题
- 修复WEB页面或者目录扫描的问题
- 修复使用默认python执行命令跳出应用商店问题
- 修复iOS应用使用IPA无结果的问题

### V1.0.7
- 新增文件自动下载功能，支持APK文件,非AppStore的IPA文件的下载以及对H5或者html页面进行缓存
- 新增后缀信息修正功能，误填任务类型可以根据后缀名进行自我修正
- 优化AI智能分析模块
- 优化入口参数以及描述信息
- 优化配置文件相关的参数信息
- 优化部分代码执行逻辑
- 优化README.md内容
- 优化域名过滤规则
- 修复自动下载进度问题
- 修复以目录的方式对Android反编译原目录被覆盖的问题
- 修复AI分析完毕后不能很好过滤的问题

### V1.0.6
- 新增AI智能分析快速过滤第三方URL地址
- 新增Domain\Title\CDN识别功能
- 优化Excel文件内容输出格式
- 优化URL和IP筛选规则
- 优化全局日志输出
- 修复APK下多DEX文件搜索结果不准确的问题

### V1.0.5
- 新增对DOM、SAX、DOM4J、JDOM等XML解析组件的识别
- 新增反编译失败后提交issues入口
- 新增ipa壳识别功能，将能够更好的对壳进行识别
- 新增macho文件扫描功能
- 新增结果url和ip地址单独输出到excel
- 优化后缀名获取方式 
- 优化任务控制中心，将分散的入口整合为一个
- 优化任务处理逻辑，识别到有壳后，停止执行后继逻辑
- 修复部分DEX格式原因导致无法进行反编译问题
- 修复ipa包中存在中文路径不能识别macho问题

### V1.0.4
- 新增对Flutter框架检测支持
- 对输出结果整体去重
- 修复部门APK没有加固信息导致越界问题
- 修复部分APK没有资源文件导致目录找不到问题

### V1.0.3_fix
- 修复打包遗漏的app.py文件

### V1.0.3
- 新增对Android包名采集规则
- 优化结果输出规则

### V1.0.2
- 新增对WEB页面以及开源代码的静态扫描支持
- 新增Web相关静态扫描规则支持

### V1.0.1
- 新增对IPA文件的静态扫描支持
- 新增IPA相关静态扫描规则支持
- 新增对Android加固信息特征识别

### V1.0.0
- 支持目录批量扫描
- 支持DEX、APK、Smali、HTML、JS、等文件的静态资源采集
- 支持自定义扫描规则
- 支持IP地址信息采集
- 支持URL地址信息采集
- 支持中间件信息采集
- 支持多线程
- 支持忽略资源文件采集