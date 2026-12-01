import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { api, ApiError } from '../lib/api';

const fetchMock = vi.fn();

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal('fetch', fetchMock);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

describe('api client', () => {
  it('lists projects from /api/projects', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse([{ id: 'proj_1', name: 'router' }]));
    const projects = await api.listProjects();
    expect(fetchMock).toHaveBeenCalledWith('/api/projects', expect.objectContaining({ headers: expect.any(Object) }));
    expect(projects[0].id).toBe('proj_1');
  });

  it('posts a new project as JSON', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse({ id: 'proj_2', name: 'new' }, 201));
    await api.createProject('new', 'notes');
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe('/api/projects');
    expect(init.method).toBe('POST');
    expect(JSON.parse(init.body)).toEqual({ name: 'new', description: 'notes' });
  });

  it('surfaces the server error message and status', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse({ error: 'this project already has firmware' }, 409));
    const error = await api.getProject('proj_1').catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ApiError);
    expect((error as ApiError).status).toBe(409);
    expect((error as ApiError).message).toBe('this project already has firmware');
  });

  it('falls back to the status text when the body is not JSON', async () => {
    fetchMock.mockResolvedValueOnce(new Response('<html>', { status: 502, statusText: 'Bad Gateway' }));
    const error = await api.listJobs('proj_1').catch((e: unknown) => e);
    expect((error as ApiError).message).toBe('Bad Gateway');
    expect((error as ApiError).status).toBe(502);
  });
});
