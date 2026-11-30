import {
  SUPPORTED_FIELD_TYPES,
  validateComplianceDraft,
} from './complianceValidator.mjs';

export { SUPPORTED_FIELD_TYPES };

/**
 * Evaluates parameter applicability rule trees against branch data.
 */
function resolveField(branch, fieldPath) {
  if (!fieldPath) return undefined;
  const normalized = {
    category: branch.category,
    state: branch.state,
    city: branch.city,
    regionCode: branch.region_code || branch.regionCode,
    code: branch.code,
    isActive: branch.is_active ?? branch.isActive,
  };
  if (fieldPath in normalized) return normalized[fieldPath];

  const attrs = branch.attributes || {};
  if (fieldPath.startsWith('attributes.')) {
    const key = fieldPath.slice('attributes.'.length);
    return attrs[key];
  }
  if (fieldPath in attrs) return attrs[fieldPath];

  return fieldPath.split('.').reduce((acc, part) => (acc == null ? undefined : acc[part]), branch);
}

function evaluateLeaf(branch, leaf) {
  const actual = resolveField(branch, leaf.field);
  const expected = leaf.value;
  switch (leaf.operator) {
    case 'eq':
      return actual === expected || String(actual) === String(expected);
    case 'neq':
      return actual !== expected && String(actual) !== String(expected);
    case 'in': {
      const list = Array.isArray(expected)
        ? expected
        : String(expected || '')
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean);
      return list.map(String).includes(String(actual));
    }
    case 'not_in': {
      const list = Array.isArray(expected)
        ? expected
        : String(expected || '')
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean);
      return !list.map(String).includes(String(actual));
    }
    case 'gt':
      return Number(actual) > Number(expected);
    case 'gte':
      return Number(actual) >= Number(expected);
    case 'lt':
      return Number(actual) < Number(expected);
    case 'lte':
      return Number(actual) <= Number(expected);
    case 'contains':
      return String(actual || '')
        .toLowerCase()
        .includes(String(expected || '').toLowerCase());
    case 'exists':
      return expected === false ? actual == null || actual === '' : actual != null && actual !== '';
    default:
      return false;
  }
}

export function evaluateApplicability(branch, ruleNode) {
  if (!ruleNode || (typeof ruleNode === 'object' && Object.keys(ruleNode).length === 0)) {
    return true;
  }
  if (ruleNode.combinator) {
    const children = Array.isArray(ruleNode.rules) ? ruleNode.rules : [];
    if (children.length === 0) return true;
    if (ruleNode.combinator === 'all') {
      return children.every((child) => evaluateApplicability(branch, child));
    }
    if (ruleNode.combinator === 'any') {
      return children.some((child) => evaluateApplicability(branch, child));
    }
    if (ruleNode.combinator === 'not') {
      return !children.some((child) => evaluateApplicability(branch, child));
    }
  }
  if (ruleNode.field && ruleNode.operator) {
    return evaluateLeaf(branch, ruleNode);
  }
  return true;
}

export function validateRecordSubmission(args) {
  return validateComplianceDraft(args);
}
