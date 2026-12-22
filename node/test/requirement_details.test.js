import { test } from 'node:test';
import assert from 'node:assert/strict';
import { GraphQLClient } from '../src/conviso_mcp/graphql_client.js';

test('get_requirement requests checklist items (check) alongside requirement details', async () => {
  const client = new GraphQLClient('https://example.invalid/graphql', 'test');
  let request;
  const fakeChecks = [
    {
      id: '45018',
      label: 'Validar payloads de entrada com schema estrito',
      description: 'Use strict schema validation on all API inputs.',
      reference: 'ASVS 5.1.3',
    },
  ];

  client.execute = async (query, variables) => {
    request = { query, variables };
    return {
      requirement: {
        id: '3320',
        label: '[AppSec Compliance][API] QA - Validação de Entrada e Autenticação',
        check: fakeChecks,
      },
    };
  };

  const result = await client.get_requirement(843, 3320);

  assert.deepEqual(request.variables, { companyId: 843, id: 3320 });
  assert.match(request.query, /id\s+label\s+description\s+global\s+createdAt\s+updatedAt/);
  assert.match(request.query, /check\s*{\s*id\s+label\s+description\s+reference\s*}/);
  assert.deepEqual(result.requirement.check, fakeChecks);
});

test('get_requirement preserves empty check array when template has no checklist items', async () => {
  const client = new GraphQLClient('https://example.invalid/graphql', 'test');
  client.execute = async () => ({
    requirement: {
      id: '100',
      label: 'Empty template',
      check: [],
    },
  });

  const result = await client.get_requirement(843, 100);
  assert.deepEqual(result.requirement.check, []);
});
