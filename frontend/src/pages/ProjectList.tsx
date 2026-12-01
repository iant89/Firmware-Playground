import { useEffect, useState, type FormEvent } from 'react';
import { Button, Card, Input, MessageStrip, Table, type TableColumn } from '@enterprise-ui/react';
import { api, type Project } from '../lib/api';
import { formatTime } from '../lib/format';

export function ProjectList() {
  const [projects, setProjects] = useState<Project[] | null>(null);
  const [name, setName] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = () =>
    api
      .listProjects()
      .then(setProjects)
      .catch((e: Error) => setError(e.message));

  useEffect(() => {
    load();
  }, []);

  const create = async (event: FormEvent) => {
    event.preventDefault();
    const trimmed = name.trim();
    if (!trimmed) return;
    setBusy(true);
    setError(null);
    try {
      const project = await api.createProject(trimmed);
      window.location.hash = `#/projects/${project.id}`;
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const columns: TableColumn<Project>[] = [
    { id: 'name', header: 'Project', rowHeader: true, accessor: 'name', sortable: true },
    { id: 'created', header: 'Created', cell: (p) => formatTime(p.created_at), accessor: 'created_at', sortable: true },
    {
      id: 'firmware',
      header: 'Firmware',
      cell: (p) => (p.firmware_artifact_id ? 'Uploaded' : 'None yet'),
    },
  ];

  return (
    <div className="fp-stack">
      <Card title="New project">
        <form className="fp-form-row" onSubmit={create}>
          <Input
            label="Project name"
            value={name}
            onChange={(event) => setName(event.target.value)}
            maxLength={120}
            placeholder="router-fw-2026"
          />
          <Button type="submit" variant="primary" disabled={busy || !name.trim()}>
            Create project
          </Button>
        </form>
      </Card>

      {error && <MessageStrip tone="error">{error}</MessageStrip>}

      <Card title="Projects">
        {projects === null ? (
          <p>Loading projects…</p>
        ) : projects.length === 0 ? (
          <p>No projects yet. Create one above, then upload a firmware image into it.</p>
        ) : (
          <Table
            columns={columns}
            data={projects}
            getRowId={(p) => p.id}
            onRowClick={(p) => {
              window.location.hash = `#/projects/${p.id}`;
            }}
            caption="Projects"
          />
        )}
      </Card>
    </div>
  );
}
