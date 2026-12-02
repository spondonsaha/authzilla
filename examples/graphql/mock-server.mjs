import http from 'node:http';

const PORT = Number(process.env.PORT || 8788);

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

function send(res, status, body) {
  res.writeHead(status, { 'content-type': 'application/json' });
  res.end(JSON.stringify(body));
}

function readJson(req) {
  return new Promise(resolve => {
    let data = '';
    req.on('data', chunk => {
      data += chunk;
    });
    req.on('end', () => {
      try {
        resolve(data ? JSON.parse(data) : {});
      } catch {
        resolve({});
      }
    });
  });
}

function denied(message) {
  return { errors: [{ message }], data: null };
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host}`);
  if (url.pathname !== '/graphql') {
    send(res, 404, { error: 'not found' });
    return;
  }
  if (req.method !== 'POST') {
    send(res, 405, { error: 'method not allowed' });
    return;
  }

  const who = identity(req);
  const body = await readJson(req);
  const operation = body.operationName;
  const variables = body.variables || {};
  console.log(`POST /graphql op=${operation} as=${who}`);

  if (operation === 'ListPets') {
    if (who === 'anon') return send(res, 200, denied('unauthorized'));
    return send(res, 200, { data: { pets: [...pets.values()] } });
  }

  if (operation === 'GetPet') {
    if (who === 'anon') return send(res, 200, denied('unauthorized'));
    const id = Number(variables.id);
    const pet = pets.get(id);
    // VULNERABLE: no ownership check -> BOLA.
    return send(res, 200, { data: { pet: pet || null } });
  }

  if (operation === 'CreatePet') {
    if (who === 'anon') return send(res, 200, denied('unauthorized'));
    const name = typeof variables.name === 'string' ? variables.name : 'unnamed';
    const id = nextId++;
    const pet = { id, name, owner: who };
    pets.set(id, pet);
    return send(res, 200, { data: { createPet: pet } });
  }

  if (operation === 'UpdatePet') {
    if (who === 'anon') return send(res, 200, denied('unauthorized'));
    const id = Number(variables.id);
    const pet = pets.get(id);
    if (!pet) return send(res, 200, { data: { updatePet: null } });
    // VULNERABLE: no ownership check -> BOLA write.
    pet.name = typeof variables.name === 'string' ? variables.name : pet.name;
    return send(res, 200, { data: { updatePet: pet } });
  }

  if (operation === 'SearchPets') {
    if (who === 'anon') return send(res, 200, denied('unauthorized'));
    const term = String(variables.term || '').toLowerCase();
    return send(res, 200, {
      data: {
        searchPets: [...pets.values()].filter(pet =>
          pet.name.toLowerCase().includes(term),
        ),
      },
    });
  }

  if (operation === 'Me') {
    if (who === 'anon') return send(res, 200, denied('unauthorized'));
    return send(res, 200, { data: { me: { id: who, role: who } } });
  }

  if (operation === 'AdminUsers') {
    if (who === 'anon') return send(res, 200, denied('unauthorized'));
    // VULNERABLE: any authenticated caller gets admin data -> BAC.
    return send(res, 200, {
      data: { adminUsers: [{ id: 1, email: 'admin@example.com' }] },
    });
  }

  send(res, 200, denied('unknown operation'));
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`Authzilla GraphQL demo listening on http://127.0.0.1:${PORT}/graphql`);
});
