import { rich } from '../../types.ts';
import type english from './en.ts';

export const source = '446898095e88';

export default {
	title: 'Auth0 与 Keycloak 替代',
	description:
		'FoxAuth 与 Keycloak、Auth0、Zitadel、authentik 和 Ory Hydra 在托管、协议、管理和许可上的对比，注明日期和来源。',
	eyebrow: '对比',
	heading: 'FoxAuth 与 Auth0、Keycloak、Ory Hydra、Zitadel 和 authentik 对比。',
	lead: '每篇对比都列出我们查阅过的页面和查阅日期。如果某个产品的文档没有回答某个问题，对应的行会写「not documented」（未记载）。我们不做猜测。',
	shortVersion: {
		eyebrow: '简而言之',
		heading: '哪个服务器合适，由三个问题决定，没有一个是功能数量。',
		questions: [
			{
				question: '数据存放在哪里？',
				answer:
					'根据我们的经验，大多数选择都由这个问题决定。托管服务把你的用户放在它的基础设施上，并按用户向你收费；自托管的 FoxAuth 把用户放在你自己运行的数据库里，不向你收取任何费用；FoxAuth Cloud 把用户放在我们的基础设施上，其免费方案同样不收费。如果监管机构、合同或采购审查要求身份数据留在你自己的环境内，那么答案已经确定，本页其余内容都只是细节。'
			},
			{
				question: '费用随什么增长？',
				answer:
					'托管身份服务按月活跃用户计价，规模小时很便宜，而这种计价方式也正是大多数团队开始寻找替代方案的原因。自托管把这部分成本转移到基础设施上，以及维持服务器健康运行所需的工程时间上。规模大了以后，自托管的账单通常更小，但这笔钱仍然要花。'
			},
			{
				question: '你的团队已经在运行什么？',
				answer:
					'熟悉 JVM 和关系型数据库的团队，不管协议对比表怎么写，走向 Keycloak 的路多半都比走向其他方案的更短。对写 TypeScript 的团队来说，走向 Keycloak 的路反而更长。运维上的熟悉程度胜过功能对比的次数，比对比表显示的要多。'
			}
		],
		candour: rich(
			'FoxAuth 落后的地方，这些页面会直说：它不支持 SAML，也没有支持计划；它的首个稳定版本 ',
			{ code: '1.0.0' },
			' 直到 2026 年 10 月才发布；它也没有多年部署才能积累出的生产环境打磨。它领先的地方，表格里同样会写明：无需更高套餐就能用上银行级安全规范（DPoP、PAR、CIBA、mTLS、RAR 和 JARM），以及 AI 智能体通过与人相同的、经过审计的路径来管理实例。'
		)
	},
	lastChecked: {
		before: '最后核实于 ',
		after: (sources: number) => ` · ${sources} 个来源`
	},
	migration: {
		eyebrow: '项目迁移',
		indexHeading: '已经在运行其他认证服务器？',
		indexBody:
			'内置只读导出器支持 Keycloak、Auth0、AWS Cognito、Clerk、Firebase Auth、CSV 以及 FoxAuth 项目迁移，提供试运行计划、临时 verify_only JWKS 验签密钥、多格式或惰性密码迁移以及 GO/NO-GO 检查。正在从其他系统迁入？我们也可以按需定制导出器并协助完成迁移。',
		keycloak: {
			heading: '从 Keycloak 迁移',
			body: 'FoxAuth 内置针对 kc.sh 导出文件的只读 Keycloak 导出器，支持迁移客户端、用户组、用户、Argon2id/bcrypt/PBKDF2 密码哈希（首次登录时自动升级为原生 Argon2id）以及用于零停机切换的 verify_only JWKS 公钥，配套试运行审查与 GO/NO-GO 检查。如果有自定义 realm 或 SPI 需要协助，欢迎联系我们。'
		},
		auth0: {
			heading: '从 Auth0 迁移',
			body: 'FoxAuth 内置只读 Auth0 Management API 导出器，覆盖应用、API、角色、用户和公开 JWKS 密钥。密码哈希既可来自 Auth0 单独导出文件，也可通过 password-realm 在首次登录时进行无感惰性迁移。如果租户结构复杂，欢迎联系我们协助。'
		},
		generic: (competitor: string) => ({
			heading: `从 ${competitor} 迁移`,
			body: `FoxAuth 采用开放的 v1 迁移包格式（bundle.json 和流式 users.ndjson），并内置灵活的 CSV 用户导入器。如果你需要针对 ${competitor} 或其他身份系统的专用只读导出器，我们可以按需定制并协助完成迁移。`
		}),
		guideButton: '查看迁移指南',
		requestButton: '咨询定制迁移'
	},
	page: {
		eyebrow: '对比',
		dueForReview: '需要重新核实。',
		staleBefore: ' 最后核实于 ',
		staleMiddle: (days: number) => `（${days} 天前）。`,
		staleAfter: (competitor: string) =>
			`关于 ${competitor} 的说法可能已经过时。`,
		freshBefore: '最后核实于 ',
		freshAfter: '，对照文末所列来源。',
		changesNotice: (competitor: string) =>
			`${competitor} 在不断更新。对方文档没有写明的地方，本页会直接说明而非猜测。发现过时之处？请发邮件至 `,
		shortAnswerEyebrow: '简短结论',
		chooseCompetitor: (competitor: string) => `选择 ${competitor}，如果……`,
		chooseFoxAuth: '选择 FoxAuth，如果……',
		sideBySideEyebrow: '逐项对比',
		sideBySideHeading: '每一行都有结论和理由',
		faqEyebrow: '常见问题',
		faqHeading: '迁移前常问的问题',
		sourcesEyebrow: '参考来源',
		sourcesHeading: '我们查阅过的页面',
		tryIt: '亲自试试',
		allFeatures: '全部功能'
	},
	table: {
		legendAria: '图例',
		status: {
			yes: '内置',
			flag: '需开启开关、预览版或附加付费',
			no: '不支持',
			unknown: '文档未说明',
			na: '不适用'
		},
		verdictEven: '持平',
		verdictDifferent: '目标不同',
		rowVerdicts: '逐行结论：',
		summaryEven: '项持平',
		summaryDifferent: '项目标不同',
		summaryNote: '计数不是推荐：请按对你重要的维度权衡。',
		colDimension: '维度',
		colVerdict: '结论',
		whatTheirDocsSay: '对方文档原文'
	}
} satisfies typeof english;
