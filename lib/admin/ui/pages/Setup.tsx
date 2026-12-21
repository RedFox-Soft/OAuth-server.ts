import { useState } from 'react';
import { Form, Input, Button, Card, Flex, Typography, Alert } from 'antd';
import { UserOutlined, LockOutlined } from '@ant-design/icons';
import { KeyringStep, type GeneratedKeyring } from './setup/KeyringStep.js';
import {
	ADMIN_PASSWORD_MIN_LENGTH,
	PASSWORD_MAX_LENGTH
} from '../../../consts/password_policy.js';

interface SetupValues {
	email: string;
	password: string;
}

export function Setup() {
	const [submitting, setSubmitting] = useState(false);
	const [error, setError] = useState<string | null>(null);
	const [keyring, setKeyring] = useState<
		(GeneratedKeyring & { confirmToken: string }) | null
	>(null);

	/* The confirmation is recorded where the setup token allows it; the console asks again if it was not. */
	async function confirmSaved() {
		if (keyring) {
			await fetch('/admin/api/setup/keyring-confirmation', {
				method: 'POST',
				headers: { 'content-type': 'application/json' },
				body: JSON.stringify({ token: keyring.confirmToken })
			}).catch(() => undefined);
		}
		window.location.href = '/admin';
	}

	async function onFinish(values: SetupValues) {
		setSubmitting(true);
		setError(null);
		try {
			const res = await fetch('/admin/api/setup', {
				method: 'POST',
				headers: { 'content-type': 'application/json' },
				body: JSON.stringify(values)
			});
			if (!res.ok) {
				const body = (await res.json().catch(() => null)) as {
					message?: string;
				} | null;
				setError(body?.message || 'setup failed');
				setSubmitting(false);
				return;
			}
			const body = (await res.json().catch(() => null)) as {
				keyring?: GeneratedKeyring & { confirmToken: string };
			} | null;
			if (body?.keyring) {
				setKeyring(body.keyring);
				return;
			}
			window.location.href = '/admin';
		} catch {
			setError('setup failed');
			setSubmitting(false);
		}
	}

	if (keyring) {
		return (
			<Flex
				justify="center"
				style={{
					display: 'flex',
					minHeight: '100vh',
					alignItems: 'center',
					backgroundColor: '#f0f2f5'
				}}
			>
				<Card style={{ width: 520, padding: 24, borderRadius: 12 }}>
					<Typography.Title
						level={3}
						style={{ textAlign: 'center' }}
					>
						Save the instance keyring
					</Typography.Title>
					<KeyringStep
						keyring={keyring}
						onContinue={confirmSaved}
					/>
				</Card>
			</Flex>
		);
	}

	return (
		<Flex
			justify="center"
			style={{
				display: 'flex',
				height: '100vh',
				alignItems: 'center',
				backgroundColor: '#f0f2f5'
			}}
		>
			<Card style={{ width: 420, padding: 24, borderRadius: 12 }}>
				<Typography.Title
					level={3}
					style={{ textAlign: 'center' }}
				>
					Create the first super admin
				</Typography.Title>
				{error && (
					<Form.Item>
						<Alert
							type="error"
							showIcon
							title={error}
						/>
					</Form.Item>
				)}
				<Form<SetupValues>
					name="setup"
					layout="vertical"
					onFinish={onFinish}
				>
					<Form.Item
						name="email"
						label="Email"
						rules={[{ required: true, type: 'email' }]}
					>
						<Input
							prefix={<UserOutlined />}
							placeholder="you@example.com"
						/>
					</Form.Item>
					<Form.Item
						name="password"
						label="Password"
						rules={[
							{
								required: true,
								min: ADMIN_PASSWORD_MIN_LENGTH,
								max: PASSWORD_MAX_LENGTH
							}
						]}
					>
						<Input.Password
							prefix={<LockOutlined />}
							placeholder={`at least ${ADMIN_PASSWORD_MIN_LENGTH} characters`}
						/>
					</Form.Item>
					<Form.Item>
						<Button
							block
							type="primary"
							htmlType="submit"
							loading={submitting}
						>
							Create super admin
						</Button>
					</Form.Item>
				</Form>
			</Card>
		</Flex>
	);
}
