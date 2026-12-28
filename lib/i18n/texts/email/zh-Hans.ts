import type { EmailTexts } from './index.js';

export const zhHans: EmailTexts = {
	pasteLink: '或者将此链接粘贴到浏览器中：',
	verification: {
		heading: '验证您的电子邮件地址',
		intro: '感谢您注册{app}。请确认此电子邮件地址，以激活您的账户。',
		ignore: '如果您没有创建此账户，可以放心忽略这封电子邮件。',
		link: {
			subject: '验证您在{app}的电子邮件地址',
			button: '验证电子邮件地址',
			text: '验证您在{app}的电子邮件地址。\n\n打开此链接以确认您的地址：\n{url}\n\n如果您没有创建此账户，可以忽略这封电子邮件。'
		},
		code: {
			subject: '您的{app}验证码',
			prompt: '请输入此验证码，以确认您的地址：',
			expiry: '此验证码很快就会过期。请勿与任何人分享。',
			text: '验证您在{app}的电子邮件地址。\n\n您的验证码是：{code}\n\n此验证码很快就会过期。如果您没有创建此账户，可以忽略这封电子邮件。'
		}
	},
	passwordReset: {
		subject: '重置您的{app}密码',
		heading: '重置您的密码',
		intro: '我们收到了为您的{app}账户设置新密码的请求。',
		button: '设置新密码',
		expiry: '此链接将在一小时后过期，且只能使用一次。',
		ignore:
			'如果您没有请求重置密码，可以放心忽略这封电子邮件——您当前的密码仍然有效。',
		text: '重置您的{app}密码。\n\n打开此链接以设置新密码：\n{url}\n\n此链接将在一小时后过期，且只能使用一次。\n\n如果您没有请求重置密码，可以忽略这封电子邮件——您当前的密码仍然有效。'
	},
	invitation: {
		subject: '设置您在{bucket}的密码',
		heading: '您受邀加入{bucket}',
		intro: '管理员已在{bucket}为您创建了账户。请设置密码，即可开始登录。',
		button: '设置密码',
		expiry:
			'此链接在 7 天内有效，且只能使用一次。设置密码的同时也会确认此电子邮件地址。',
		ignore:
			'如果您并未预期收到这封邮件，可以忽略它——在设置密码之前，不会发生任何事情。',
		text: '您受邀加入{bucket}。\n\n管理员已为您创建了账户。打开此链接以设置您的密码：\n{url}\n\n此链接在 7 天内有效，且只能使用一次。设置密码的同时也会确认此电子邮件地址。\n\n如果您并未预期收到这封邮件，可以忽略它——在设置密码之前，不会发生任何事情。'
	},
	connectedAccount: {
		brokenSubject: '请重新连接您在{bucket}的{service}账户',
		brokenHeading: '您的{service}账户需要重新连接',
		brokenIntro:
			'您连接到{bucket}的{service}账户{label}已无法使用：{service}不再接受其访问权限。在您重新连接之前，您允许使用它的应用都无法使用它。',
		removedSubject: '您的{service}账户已与{bucket}断开连接',
		removedHeading: '您的{service}账户已断开连接',
		removedIntro:
			'{bucket}的一位管理员断开了您的{service}账户{label}。您允许使用它的应用将无法再使用它。',
		serviceRemovedIntro:
			'{bucket}不再提供{service}，因此您的{service}账户{label}已断开连接。您允许使用它的应用将无法再使用它。',
		button: '打开已连接的账户'
	},
	twoStep: {
		linkEnrolSubject: '为{service}开启两步验证',
		linkReplaceSubject: '将{service}的两步验证转移到另一部手机',
		linkReenrolSubject: '为{service}设置新的身份验证器应用',
		linkHeading: '确认是您本人',
		linkEnrolIntro:
			'有人（希望是您）开始为您在{service}的账户{email}开启两步验证。请在 10 分钟内用同一个浏览器打开此链接以继续。',
		linkReplaceIntro:
			'有人（希望是您）开始将您在{service}的账户{email}的两步验证转移到另一部手机。请在 10 分钟内用同一个浏览器打开此链接以继续。',
		linkReenrolIntro:
			'要以{email}完成登录{service}，请设置新的身份验证器应用。请在 10 分钟内用同一个浏览器打开此链接以继续。',
		linkWarning: '如果这不是您本人的操作，请修改密码。切勿转发此链接。',
		linkButton: '继续',
		onSubject: '您的{service}账户已开启两步验证',
		onIntro:
			'您在{service}的账户{email}已于{date}开启两步验证。今后每次用密码登录{service}时，还需要输入身份验证器应用中的验证码。',
		changedSubject: '两步验证已转移到另一部手机',
		changedIntro:
			'您在{service}的账户{email}的两步验证已于{date}转移到另一个身份验证器应用。旧应用中的验证码不再有效。',
		disownLine:
			'如果这不是您本人的操作，请在 72 小时内通过此链接将其移除，然后修改密码：',
		disownButton: '这不是我',
		offSubject: '您的{service}账户已关闭两步验证',
		offIntro:
			'您在{service}的账户{email}已于{date}关闭两步验证。现在登录只需要密码。',
		offWarning:
			'如果这不是您本人的操作，请修改密码，并告知{service}的运营人员。',
		removedSubject: '您的{service}账户的两步验证已被移除',
		removedIntro:
			'{service}的运营人员已于{date}从您的账户{email}中移除了身份验证器应用。现在登录只需要密码。',
		removedAgainSelf: '如需重新开启两步验证，请打开您的账户页面：',
		removedAgainRequired:
			'{service}要求所有人输入验证码，因此您将在下次登录时、在我们发送的邮件链接之后设置新的身份验证器应用。',
		removedWarning: '如果您没有提出此请求，请告知他们。',
		guessSubject: '有人用您的{service}密码登录',
		guessIntro:
			'有人用您账户{email}的密码登录了{service}，但随后未能提供身份验证器应用中的验证码。您的账户目前是安全的，但您的密码已不再是秘密。',
		guessAdvice: '请修改密码：在{service}的登录页面上选择“{forgot}”。',
		pageButton: '打开两步验证'
	},
	newSignIn: {
		subject: '{service}有新的登录',
		heading: '您的账户有新的登录',
		intro: '有人以{email}的身份登录了{service}。',
		when: '时间：{when}（UTC）',
		app: '登录到：{app}',
		method: '方式：{method}',
		browser: '浏览器：{browser}',
		place: '地点：{place}',
		network: '网络：{network}',
		whyNetwork: '过去 90 天内，没有人从这个网络登录过此账户。',
		whyBrowser: '过去 90 天内，没有人用这个浏览器登录过此账户。',
		whyBoth: '过去 90 天内，没有人从这个网络或用这个浏览器登录过此账户。',
		ifYou: '如果是您本人，可以忽略这封邮件。',
		ifNot:
			'如果不是您，请立即退出所有登录。此链接只能使用一次，72 小时内有效：',
		button: '不是我',
		console: 'FoxAuth 控制台'
	},
	passkeys: {
		linkAddSubject: '确认是您本人，以添加通行密钥',
		linkRemoveSubject: '确认是您本人，以删除通行密钥',
		linkHeading: '确认是您本人',
		linkAddIntro:
			'请在 10 分钟内，在您发出请求的同一浏览器中打开此链接，为您的{service}账户添加通行密钥。',
		linkRemoveIntro:
			'请在 10 分钟内，在您发出请求的同一浏览器中打开此链接，从您的{service}账户中删除通行密钥。',
		linkIgnore: '如果这不是您的请求，请忽略此邮件。',
		linkButton: '继续',
		addedSubject: '您的{service}账户添加了一个通行密钥',
		addedIntro:
			'{date} UTC，您的{service}账户 {email} 在 {device} 上添加了一个通行密钥。',
		addedIntroNoDevice:
			'{date} UTC，您的{service}账户 {email} 添加了一个通行密钥。',
		addedUse: '现在您可以用它代替密码登录{service}。',
		disownLine:
			'如果这不是您本人操作，请在 72 小时内通过此链接将其删除，然后更改密码：',
		disownButton: '不是我',
		conditionalUse:
			'在您确认之前，此通行密钥的作用与您的密码相同。如果是您创建的，请在创建它的浏览器中打开此链接：',
		confirmButton: '是的，是我本人',
		conditionalDisownLine:
			'如果这不是您本人操作，请通过此链接将其删除，然后更改密码：',
		linksLast: '两个链接均在 72 小时内有效。',
		removedSubject: '您的{service}账户删除了一个通行密钥',
		removedIntro:
			'于 {date} 在 {device} 上创建的通行密钥已不能再用于登录{service}。',
		removedIntroNoDevice: '于 {date} 创建的通行密钥已不能再用于登录{service}。',
		revokedIntro:
			'{service}的运营人员从您的账户 {email} 中删除了一个通行密钥。该密钥于 {date} 在 {device} 上创建。',
		revokedIntroNoDevice:
			'{service}的运营人员从您的账户 {email} 中删除了一个通行密钥。该密钥于 {date} 创建。',
		revokedAllSubject: '您的{service}账户的通行密钥已被删除',
		revokedAllIntro:
			'{service}的运营人员删除了您的账户 {email} 的所有通行密钥，共 {count} 个。',
		signedOutEverywhere: '您已在所有设备上退出登录。',
		revokedTell: '如果您没有提出此请求，请告知他们。',
		registerLinkSubject: '确认您的邮箱以创建{service}通行密钥',
		registerLinkHeading: '完成账户创建',
		registerLinkIntro:
			'请在 10 分钟内，在您发起注册的同一浏览器中打开此链接，为您的{service}账户（{email}）创建通行密钥。',
		registerLinkButton: '使用通行密钥继续',
		registerCodeSubject: '您的{service}注册验证码',
		registerCodeHeading: '确认您的电子邮件地址',
		registerCodeIntro:
			'请在 10 分钟内，在您发起注册的同一浏览器中输入此 6 位验证码，以创建{service}通行密钥：',
		registerExistsSubject: '您已有{service}账户',
		registerExistsHeading: '账户已存在',
		registerExistsIntro:
			'有人尝试使用 {email} 创建新的{service}账户，但该邮箱已注册。您的账户未作任何更改。请使用现有方式登录或在需要时恢复访问。',
		recoverySubject: '恢复您的{service}通行密钥',
		recoveryHeading: '添加新的通行密钥',
		recoveryIntro:
			'请在 10 分钟内，在您发起请求的同一浏览器中打开此链接，为您的{service}账户（{email}）添加新的通行密钥。',
		recoveryButton: '添加新的通行密钥',
		adminLinkSubject: '为您的{service}账户设置通行密钥',
		adminLinkHeading: '设置您的通行密钥',
		adminLinkIntro:
			'管理员向您发送了一个一次性链接，用于为您的{service}账户（{email}）添加通行密钥。请在 24 小时内在您要保存通行密钥的设备上打开它。',
		adminLinkButton: '设置通行密钥',
		adminLinkNote:
			'如果您的账户启用了身份验证器应用，还需要输入其中的验证码。如果您未预期收到此链接，请忽略此邮件。'
	},
	adaptiveEmailOtp: {
		subject: '您的 {app} 登录确认验证码',
		heading: '确认此次登录',
		intro:
			'我们检测到您的 {app} 账户出现异常登录环境。请在同一个浏览器中输入此一次性验证码以继续：',
		expiry: '此验证码 10 分钟内有效且仅限使用一次。请勿泄露给任何人。',
		ignore: '如果这不是您本人操作，请立即更改密码。',
		text: '确认您对 {app} 的登录。\n\n您的一次性验证码是：{code}\n\n此验证码 10 分钟内有效且仅限使用一次。请勿泄露给任何人。如果这不是您本人操作，请立即更改密码。'
	}
};
