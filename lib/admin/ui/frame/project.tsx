import {
	createContext,
	useCallback,
	useContext,
	useEffect,
	useMemo,
	useRef,
	useState,
	type ReactNode
} from 'react';
import type { BucketSummary, BucketView } from '../pages/bucketView.js';
import { request } from './request.js';

export interface ProjectState {
	bucketId: string;
	bucket: BucketView | null;
	summary: BucketSummary | null;
	summaryFailed: boolean;
	groupNames: Map<string, string>;
	loading: boolean;
	loadStatus: number | null;
	loadMessage: string | null;
	reload: () => Promise<void>;
}

const ProjectContext = createContext<ProjectState | null>(null);

/*
 * Shared state for the active project workspace (`/admin/projects/:project/*`), mounted by
 * Layout with `key={projectId}`. Both the contextual sidebar and BucketDetail read the same
 * project read and summary, so switching between project sections never flashes a skeleton or
 * triggers duplicate fetches, and mutating a project refreshes the sidebar counts in step.
 */
export function ProjectProvider({
	bucketId,
	pathname,
	children
}: {
	bucketId: string;
	pathname: string;
	children: ReactNode;
}) {
	const base = `/admin/api/projects/${encodeURIComponent(bucketId)}`;
	const [bucket, setBucket] = useState<BucketView | null>(null);
	const [summary, setSummary] = useState<BucketSummary | null>(null);
	const [summaryFailed, setSummaryFailed] = useState(false);
	const [groupNames, setGroupNames] = useState<Map<string, string>>(new Map());
	const [loading, setLoading] = useState(true);
	const [loadStatus, setLoadStatus] = useState<number | null>(null);
	const [loadMessage, setLoadMessage] = useState<string | null>(null);
	const requestSeq = useRef(0);

	// Every state write follows an await, so calling this from useEffect satisfies
	// react-hooks/set-state-in-effect without leaving stale loading flags.
	const fetchProject = useCallback(async () => {
		const seq = ++requestSeq.current;
		try {
			const [b, s, scope] = await Promise.all([
				request<BucketView>('GET', base),
				request<BucketSummary>('GET', `${base}/summary`),
				request<{ available: { id: string; name: string }[] }>(
					'GET',
					'/admin/api/scope'
				)
			]);
			if (seq !== requestSeq.current) return;
			if (!b.ok) {
				setLoadStatus(b.status);
				setLoadMessage(b.error.message);
				return;
			}
			setLoadStatus(null);
			setLoadMessage(null);
			setBucket(b.data);
			setSummary(s.ok ? s.data : null);
			setSummaryFailed(!s.ok);
			if (scope.ok) {
				setGroupNames(new Map(scope.data.available.map((g) => [g.id, g.name])));
			}
		} finally {
			if (seq === requestSeq.current) {
				setLoading(false);
			}
		}
	}, [base]);

	// Re-fetch silently on pathname changes within the same project so sidebar counts and badges
	// stay accurate after edits made on child entity pages (ApplicationPage, UserPage, ApiPage, …).
	useEffect(() => {
		void fetchProject();
	}, [fetchProject, pathname]);

	const value = useMemo<ProjectState>(
		() => ({
			bucketId,
			bucket,
			summary,
			summaryFailed,
			groupNames,
			loading,
			loadStatus,
			loadMessage,
			reload: fetchProject
		}),
		[
			bucketId,
			bucket,
			summary,
			summaryFailed,
			groupNames,
			loading,
			loadStatus,
			loadMessage,
			fetchProject
		]
	);

	return (
		<ProjectContext.Provider value={value}>{children}</ProjectContext.Provider>
	);
}

export function useProject(): ProjectState {
	const value = useContext(ProjectContext);
	if (!value) throw new Error('the project context is not mounted');
	return value;
}

export function useOptionalProject(): ProjectState | null {
	return useContext(ProjectContext);
}
