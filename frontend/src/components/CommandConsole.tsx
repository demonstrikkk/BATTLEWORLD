import { useEffect, useRef, useState, type ChangeEvent, type FormEvent } from 'react';
import type { ApprovalDecision, ArenaMode, BattleSession, FeedMessage } from '../types/arena';
import type { ProjectSubmissionState } from '../state/BattleContext';
import { formatClock } from '../utils/format';
import { ApprovalPanel } from './ApprovalPanel';
import { SendIcon } from './Icons';

function MessageBody({ message }: { message: FeedMessage }) {
  return (
    <>
      {message.text && <p className="feed-message__text">{message.text}</p>}
      {message.evidence && (
        <div className="evidence-card">
          <div className="evidence-card__head">
            <span>PROOF-OF-EXPLOIT // EVIDENCE</span>
            <span className="evidence-card__status">CAPTURED</span>
          </div>
          <dl>
            <div>
              <dt>Identifier</dt>
              <dd>{message.evidence.identifier}</dd>
            </div>
            <div>
              <dt>Runtime proof</dt>
              <dd className="mono">{message.evidence.canary}</dd>
            </div>
            <div>
              <dt>Request</dt>
              <dd>{message.evidence.endpoint}</dd>
            </div>
            <div>
              <dt>HTTP</dt>
              <dd>{message.evidence.httpStatus}</dd>
            </div>
            <div>
              <dt>Payload</dt>
              <dd>{message.evidence.payload}</dd>
            </div>
          </dl>
        </div>
      )}
      {message.patch && (
        <div className="patch-card">
          <div className="patch-card__head">
            <span>PATCH {message.patch.status}</span>
            <span>Attempt {message.patch.attempt}</span>
          </div>
          <div className="patch-card__file">{message.patch.file}</div>
          <p>{message.patch.summary}</p>
          {message.patch.gateDetail && (
            <small className="patch-card__detail">{message.patch.gateDetail}</small>
          )}
        </div>
      )}
    </>
  );
}

export function CommandConsole({
  session,
  mode,
  submission,
  onProject,
  onDecision,
}: {
  session: BattleSession;
  mode: ArenaMode;
  submission: ProjectSubmissionState;
  onProject: (file: File) => Promise<void>;
  onDecision: (
    approvalId: string,
    decision: ApprovalDecision
  ) => Promise<{ ok: boolean; error?: string }>;
}) {
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const feedRef = useRef<HTMLDivElement>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const busy = submission.status === 'uploading' || submission.status === 'starting';

  useEffect(() => {
    const container = feedRef.current;
    if (!container) return;
    const reduceMotion = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
    container.scrollTo({
      top: container.scrollHeight,
      behavior: reduceMotion ? 'auto' : 'smooth',
    });
  }, [session.messages.length]);

  function chooseFile() {
    if (busy) return;
    fileInputRef.current?.click();
  }

  function handleFileChange(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0] ?? null;
    setSelectedFile(file);
    event.target.value = '';
  }

  function submit() {
    if (!selectedFile || busy) return;
    void onProject(selectedFile);
  }

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (selectedFile) {
      submit();
    } else {
      chooseFile();
    }
  }

  function launchLabel(): string {
    if (submission.status === 'uploading') return 'Uploading…';
    if (submission.status === 'starting') return 'Starting…';
    if (selectedFile) return 'Launch project';
    return 'Select project';
  }

  const statusDetail =
    submission.status === 'uploading'
      ? 'Uploading, validating, isolating, and analyzing the project…'
      : submission.status === 'starting' && submission.project?.tier
        ? `Analyzer tier: ${submission.project.tier} · starting live battle…`
        : session.messages.length > 0
          ? 'Select another ZIP archive to start a new engagement.'
          : mode === 'mock'
            ? 'Local simulation · deterministic demonstration telemetry'
            : 'Live backend · Analyzer tier controls the Red starting phase';

  return (
    <section className="command-console" aria-label="Project submission console">
      <div className="command-console__header">
        <div>
          <span className="eyebrow">PROJECT INTAKE // TACTICAL COMMAND RELAY</span>
          <h2>Project submission</h2>
        </div>
        <span className={`feed-mode feed-mode--${mode}`}>
          <i aria-hidden="true" />
          {mode === 'mock' ? 'SIMULATED FEED' : 'LIVE FEED'}
        </span>
      </div>

      <div
        className="command-console__feed"
        ref={feedRef}
        role="log"
        aria-live="polite"
        aria-label="Battle mission feed"
      >
        {session.messages.length === 0 ? (
          <div className="command-console__empty">
            <span className="command-console__mark" aria-hidden="true">
              {">_"}
            </span>
            <h3>No active engagement.</h3>
            <p>
              Upload your project and let the Analyzer determine its starting security risk.{' '}
              <strong className="text-red">EMPEROR DOOM</strong> attacks through registered MCP
              probes; <strong className="text-blue">NOMAD GLADIATOR</strong> answers with a source
              patch, both verification gates, and human approval when required.
            </p>
            <div className="prompt-suggestions">
              <div className="prompt-suggestion">
                <span className="prompt-suggestion__label">SECURE PROJECT INTAKE</span>
                <span className="prompt-suggestion__detail">
                  ZIP archives are validated entry by entry, extracted into an isolated Git
                  workspace, and never executed during upload.
                </span>
              </div>
              <div className="prompt-suggestion">
                <span className="prompt-suggestion__label">ZERO-LEAK TIER ROUTING</span>
                <span className="prompt-suggestion__detail">
                  The Analyzer keeps its rationale in TraceAI and sends only the four-word starting
                  tier to the Arena.
                </span>
              </div>
            </div>
            <p className="command-console__demo-note">
              {mode === 'mock'
                ? 'Simulation mode: deterministic local telemetry only. No live Arena Runner is connected.'
                : 'Live mode: uploaded archives are analyzed and patched only inside an isolated Arena workspace.'}
            </p>
          </div>
        ) : (
          session.messages.map((message) => (
            <article
              key={message.id}
              className={`feed-message feed-message--${message.actor} feed-message--tone-${message.tone}`}
            >
              <div className="feed-message__rail" aria-hidden="true">
                <span className="feed-message__avatar">
                  {message.actor === 'operator'
                    ? 'OP'
                    : message.actor === 'red'
                      ? 'ED'
                      : message.actor === 'blue'
                        ? 'NG'
                        : message.actor === 'gate'
                          ? 'VG'
                          : message.actor === 'approval'
                            ? 'HA'
                            : 'AC'}
                </span>
                <span className="feed-message__spine" />
              </div>
              <div className="feed-message__content">
                <header className="feed-message__header">
                  <div className="feed-message__identity">
                    <strong>{message.title}</strong>
                    {message.simulated && <span className="sim-tag">SIM</span>}
                  </div>
                  <time dateTime={message.at}>{formatClock(message.at)}</time>
                </header>
                <MessageBody message={message} />
                {message.approval && (
                  <ApprovalPanel
                    approval={message.approval}
                    mode={message.simulated ? 'mock' : 'live'}
                    onDecision={onDecision}
                  />
                )}
              </div>
            </article>
          ))
        )}
      </div>

      <form className="command-console__form" onSubmit={handleSubmit}>
        <label htmlFor="project-archive" className="sr-only">
          Project archive
        </label>
        <input
          ref={fileInputRef}
          id="project-archive"
          type="file"
          accept=".zip,application/zip"
          className="sr-only"
          onChange={handleFileChange}
          disabled={busy}
        />
        <div className="command-console__input-row">
          <span className="command-console__prompt" aria-hidden="true">
            &gt;_
          </span>
          <textarea
            rows={1}
            value={selectedFile?.name ?? ''}
            readOnly
            aria-label="Selected project archive"
            placeholder="Select a ZIP project archive..."
            onClick={chooseFile}
            disabled={busy}
          />
          <button
            type="submit"
            className="button button--gold command-console__send"
            disabled={busy || (!selectedFile && submission.status === 'uploading')}
          >
            <span>{launchLabel()}</span>
            <SendIcon />
          </button>
        </div>
        {submission.status === 'error' && submission.error && (
          <p className="approval-panel__error" role="alert">
            {submission.error}
          </p>
        )}
        <div className="command-console__meta" id="command-help">
          <span>ZIP only · validated and isolated before analysis</span>
          <span>{statusDetail}</span>
        </div>
      </form>
    </section>
  );
}
