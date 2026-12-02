import http from 'node:http';

const PORT = Number(process.env.PORT || 8787);

const pets = new Map();
let nextId = 1001;
function seed(name, owner) {
  const id = nextId++;
  pets.set(id, { id, name, owner });
}
seed('alice-cat', 'alice');
seed('bob-dog', 'bob');

function identity(req) {
  const auth = req.headers['authorization'];
  if (auth === 'Bearer admin-token') return 'admin';

  const apiKey = req.headers['x-api-key'];
  if (apiKey === 'alice-key') return 'alice';

  const cookie = req.headers['cookie'] || '';
  if (/(?:^|;\s*)session=bob-session(?:;|$)/.test(cookie)) return 'bob';

  return 'anon';
}

function send(res, status, body, extraHeaders = {}) {
  if (body === undefined) {
    res.writeHead(status, extraHeaders);
    res.end();
    return;
  }
  const payload = typeof body === 'string' ? body : JSON.stringify(body);
  res.writeHead(status, { 'content-type': 'application/json', ...extraHeaders });
  res.end(payload);
}

function readJson(req) {
  return new Promise(resolve => {
    let data = '';
    req.on('data', chunk => {
      data += chunk;
    });
    req.on('end', () => {
      try {
        resolve(data ? JSON.parse(data) : undefined);
      } catch {
        resolve(undefined);
      }
    });
  });
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host}`);
  const method = req.method || 'GET';
  const path = url.pathname;
  const who = identity(req);
  console.log(`${method} ${path} as=${who}`);

  if (method === 'GET' && path === '/api/pets') {
    send(res, 200, [...pets.values()]);
    return;
  }

  if (method === 'POST' && path === '/api/pets') {
    if (who === 'anon') return send(res, 401, { error: 'unauthorized' });
    const body = await readJson(req);
    if (!body || typeof body.name !== 'string') return send(res, 400, { error: 'name required' });
    const id = nextId++;
    const pet = { id, name: body.name, owner: who };
    pets.set(id, pet);
    send(res, 201, pet);
    return;
  }

  const petMatch = path.match(/^\/api\/pets\/(\d+)$/);
  if (petMatch) {
    const id = Number(petMatch[1]);
    const pet = pets.get(id);

    if (method === 'GET') {
      if (who === 'anon') return send(res, 401, { error: 'unauthorized' });
      if (!pet) return send(res, 404, { error: 'not found' });
      // VULNERABLE: no ownership check -> BOLA (any authenticated user reads any pet).
      send(res, 200, pet);
      return;
    }

    if (method === 'DELETE') {
      if (who === 'anon') return send(res, 401, { error: 'unauthorized' });
      if (!pet) return send(res, 404, { error: 'not found' });
      // VULNERABLE: no ownership check -> BOLA/BAC (any authenticated user deletes any pet).
      pets.delete(id);
      send(res, 204);
      return;
    }
  }

  if (method === 'GET' && path === '/api/admin/users') {
    if (who === 'anon') return send(res, 401, { error: 'unauthorized' });
    // VULNERABLE: any authenticated caller is treated as an admin -> BAC (vertical).
    send(res, 200, [{ user: 'admin' }, { user: 'alice' }, { user: 'bob' }]);
    return;
  }

  if (method === 'GET' && path === '/api/me') {
    if (who === 'anon') return send(res, 401, { error: 'unauthorized' });
    send(res, 200, { role: who });
    return;
  }

  send(res, 404, { error: 'no route' });
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`Authzilla demo API listening on http://127.0.0.1:${PORT}/api`);
});
