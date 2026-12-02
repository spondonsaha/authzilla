# GraphQL

Authzilla can test named GraphQL queries and mutations over HTTP.

It does not generate tests from a schema yet. You provide a `.graphql` document with named operations, and Authzilla turns each operation into a testable endpoint.

## Config

```yaml
target:
  baseUrl: https://api.example.com
  graphql:
    endpoint: /graphql
    operations: ./operations.graphql
    variables:
      GetUser:
        id: "{{userId}}"
      CreateUser:
        input:
          name: "scan-{{role}}"

roles:
  admin:
    auth:
      type: bearer
      token: "{{env:ADMIN_TOKEN}}"
  user:
    auth:
      type: bearer
      token: "{{env:USER_TOKEN}}"

policy:
  default: deny
  rules:
    - role: admin
      allow:
        - POST /graphql#GetUser
        - POST /graphql#CreateUser
        - POST /graphql#AdminUsers
    - role: user
      allow:
        - POST /graphql#GetUser
        - POST /graphql#CreateUser

extract:
  - endpoint: CreateUser
    jsonpath: $.data.createUser.id
    name: userId
    scope: role
```

Use `graphql.document` instead of `graphql.operations` for an inline document.

## Operations

```graphql
query GetUser($id: ID!) {
  user(id: $id) {
    id
    email
  }
}

mutation CreateUser($input: CreateUserInput!) {
  createUser(input: $input) {
    id
  }
}

query AdminUsers {
  adminUsers {
    id
    email
  }
}
```

Each operation becomes an endpoint named:

```text
POST /graphql#GetUser
POST /graphql#CreateUser
POST /graphql#AdminUsers
```

Use those names in `policy.rules`, `policy.coverage`, `requests`, and `extract`.

## Variables

Authzilla generates simple defaults from the variable type:

| GraphQL type | Default |
| --- | --- |
| `ID` | `"1"` |
| `String` | `"string"` |
| `Int` / `Float` | `0` |
| `Boolean` | `true` |
| List | `[]` |
| Custom scalar / input object | `{}` |

Override them under `graphql.variables`:

```yaml
graphql:
  variables:
    GetUser:
      id: "{{userId}}"
    CreateUser:
      input:
        name: "scan-{{role}}"
```

`"*"` applies variables to every operation:

```yaml
graphql:
  variables:
    "*":
      tenant: "example"
```

## BOLA

Extract an ID from a mutation response:

```yaml
extract:
  - endpoint: CreateUser
    jsonpath: $.data.createUser.id
    name: userId
    scope: role
```

Then reference it in another operation's variables:

```yaml
graphql:
  variables:
    GetUser:
      id: "{{userId}}"
```

Authzilla will replay `GetUser` as another role using the first role's ID and report BOLA if the response returns that user.

## GraphQL errors

GraphQL APIs often return HTTP `200` with:

```json
{
  "errors": [{ "message": "Not authorized" }],
  "data": null
}
```

Authzilla treats that as a denial, not a finding. In the console matrix it is shown as `200!`.

## Limitations

- No schema introspection or automatic operation generation yet.
- Subscriptions are skipped.
- Authorization is tested per operation, not per field or resolver.
- Field-level and nested object authorization need manual review.

## Demo

```bash
npm run mock:graphql
# second terminal
npm run demo:graphql
```

The demo runs 7 operations and reports BOLA on `GetPet` and `UpdatePet`, plus BAC on `AdminUsers`.

Run one operation:

```bash
node dist/cli.js run -c examples/graphql/scan.config.yaml --only GetPet
```
