import { rich } from '../../types.ts';
import type english from './en.ts';

export const source = 'a017f470436c';

const plural = new Intl.PluralRules('ru');

function sourceCount(count: number): string {
	const form = plural.select(count);
	if (form === 'one') return `${count} источник`;
	if (form === 'few') return `${count} источника`;
	return `${count} источников`;
}

const dayPlural = new Intl.PluralRules('ru');

function daysAgo(count: number): string {
	const form = dayPlural.select(count);
	if (form === 'one') return `${count} день`;
	if (form === 'few') return `${count} дня`;
	return `${count} дней`;
}

export default {
	title: 'Альтернатива Auth0, Keycloak и Ory Hydra',
	description:
		'Как FoxAuth соотносится с Keycloak, Auth0, Zitadel, authentik и Ory Hydra по хостингу, протоколам, администрированию и лицензии, с датой и источниками.',
	eyebrow: 'Сравнение',
	heading:
		'Сравнение FoxAuth с Auth0, Keycloak, Ory Hydra, Zitadel и authentik.',
	lead: 'В каждом сравнении перечислены страницы, которые мы прочитали, и дата, когда мы их читали. Если документация продукта не отвечала на вопрос, в строке так и написано: «not documented». Мы не гадаем.',
	shortVersion: {
		eyebrow: 'Если коротко',
		heading:
			'Какой сервер подойдёт, решают три вопроса, и ни один из них не про число возможностей.',
		questions: [
			{
				question: 'Где хранятся данные?',
				answer:
					'По нашему опыту, этот вопрос решает выбор в большинстве случаев. Управляемый сервис хранит ваших пользователей на своей инфраструктуре и берёт за них деньги; FoxAuth на вашем сервере хранит их в базе данных, которую эксплуатируете вы, и не берёт ничего. FoxAuth Cloud хранит их на нашей инфраструктуре, и его бесплатный тариф тоже ничего не стоит. Если регулятор, договор или закупочная проверка требуют, чтобы идентификационные данные оставались в вашем собственном контуре, решение уже принято, а остальное на этой странице можно считать деталями.'
			},
			{
				question: 'С чем растёт счёт?',
				answer:
					'Облачные сервисы идентификации берут плату за каждого активного пользователя в месяц. Пока вы небольшие, это дёшево, и именно из-за такой оплаты большинство команд начинает искать альтернативу. Самостоятельный хостинг переносит эти расходы на инфраструктуру и на время инженеров, которые поддерживают сервер в рабочем состоянии. При большом масштабе счёт за собственный сервер обычно меньше, но платить всё равно придётся.'
			},
			{
				question: 'Что ваша команда уже эксплуатирует?',
				answer:
					'У команды, которая свободно владеет JVM и реляционной базой данных, путь к Keycloak, скорее всего, короче, чем к чему-либо ещё, что бы ни говорили таблицы протоколов. Для команды, которая пишет на TypeScript, путь к Keycloak длиннее. Опыт эксплуатации, который уже есть у команды, перевешивает сравнение возможностей чаще, чем показывают сравнительные таблицы.'
			}
		],
		candour: rich(
			'Там, где FoxAuth отстаёт, страницы говорят об этом прямо: в нём нет поддержки SAML, и она не планируется; первый стабильный релиз, ',
			{ code: '1.0.0' },
			', вышел только в октябре 2026 года; у FoxAuth нет надёжности, которую дают годы эксплуатации в продакшене. Там, где FoxAuth впереди, строки тоже говорят об этом: профили банковского уровня (DPoP, PAR, CIBA, mTLS, RAR и JARM) без доплаты за тариф и ИИ-агент, который администрирует экземпляр тем же путём, что и человек, с записью в тот же журнал аудита.'
		)
	},
	lastChecked: {
		before: 'Последняя проверка: ',
		after: (sources: number) => ` · ${sourceCount(sources)}`
	},
	page: {
		eyebrow: 'Сравнение',
		dueForReview: 'Пора перепроверить.',
		staleBefore: ' Последняя проверка: ',
		staleMiddle: (days: number) => `, ${daysAgo(days)} назад. `,
		staleAfter: (competitor: string) =>
			`Утверждения о ${competitor} могли устареть. `,
		freshBefore: 'Последняя проверка: ',
		freshAfter: ' по указанным ниже источникам. ',
		changesNotice: (competitor: string) =>
			`${competitor} развивается. Там, где в его документации не было ответа, мы честно пишем об этом вместо догадок. Заметили неточность? Напишите нам на `,
		shortAnswerEyebrow: 'Короткий ответ',
		chooseCompetitor: (competitor: string) => `Выбирайте ${competitor}, если…`,
		chooseFoxAuth: 'Выбирайте FoxAuth, если…',
		sideBySideEyebrow: 'По пунктам',
		sideBySideHeading: 'В каждой строке — вывод и причина',
		faqEyebrow: 'Вопросы',
		faqHeading: 'Что спрашивают перед переходом',
		sourcesEyebrow: 'Источники',
		sourcesHeading: 'Что мы читали',
		tryIt: 'Попробовать самому',
		allFeatures: 'Все возможности'
	},
	table: {
		legendAria: 'Обозначения',
		status: {
			yes: 'Встроено',
			flag: 'За флагом, в preview или за доплату',
			no: 'Нет',
			unknown: 'Не описано в документации',
			na: 'Не применимо'
		},
		verdictEven: 'Наравне',
		verdictDifferent: 'Разные задачи',
		rowVerdicts: 'Итоги по строкам:',
		summaryEven: 'наравне',
		summaryDifferent: 'разные задачи',
		summaryNote:
			'Подсчёт — не рекомендация: смотрите на строки, важные именно вам.',
		colDimension: 'Критерий',
		colVerdict: 'Вывод',
		whatTheirDocsSay: 'Что сказано в документации'
	}
} satisfies typeof english;
