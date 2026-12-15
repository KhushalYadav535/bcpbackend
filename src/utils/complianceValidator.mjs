/**
 * Single shared compliance draft/submission validator (RULE-12).
 * Kept byte-for-byte identical between backend/src/utils/complianceValidator.mjs
 * and frontend/src/lib/complianceValidator.mjs (verified by RULE-12 test).
 */

export const SUPPORTED_FIELD_TYPES = [
  'PHOTO',
  'DOCUMENT',
  'YES_NO',
  'NUMBER',
  'TEXT',
  'TEXTAREA',
  'DATE',
  'TIME',
  'DATETIME',
  'DROPDOWN',
  'RADIO',
  'MULTISELECT',
  'CHECKLIST',
  'EMAIL',
  'PHONE',
  'URL',
  'CURRENCY',
  'PERCENTAGE',
  'RATING',
];

export function validateComplianceDraft({
  responseType,
  naReason,
  actionPlan,
  targetDate,
  fieldResponses = {},
  fieldsSchema = [],
}) {
  const errors = [];

  if (!['COMPLIANT', 'NOT_APPLICABLE', 'NON_COMPLIANT'].includes(responseType)) {
    errors.push({
      field: 'responseType',
      message: 'Response type must be COMPLIANT, NOT_APPLICABLE, or NON_COMPLIANT',
    });
    return errors;
  }

  if (responseType === 'NOT_APPLICABLE') {
    if (!naReason || String(naReason).trim().length < 5) {
      errors.push({
        field: 'naReason',
        message: 'A clear reason (at least 5 characters) is required when marking Not Applicable',
      });
    }
    return errors;
  }

  if (responseType === 'NON_COMPLIANT') {
    if (!actionPlan || String(actionPlan).trim().length < 5) {
      errors.push({
        field: 'actionPlan',
        message: 'Action plan is required for Non-Compliant responses',
      });
    }
    if (!targetDate) {
      errors.push({
        field: 'targetDate',
        message: 'Target rectification date is required for Non-Compliant responses',
      });
    } else {
      const todayIso = new Date().toISOString().slice(0, 10);
      if (String(targetDate).slice(0, 10) <= todayIso) {
        errors.push({
          field: 'targetDate',
          message: 'Target rectification date must be in the future',
        });
      }
    }
  }

  for (const field of fieldsSchema) {
    const val = fieldResponses?.[field.key];
    const mustCheck = responseType === 'COMPLIANT' ? Boolean(field.required) : false;

    if (!mustCheck) continue;

    switch (field.type) {
      case 'PHOTO':
      case 'DOCUMENT': {
        const list = Array.isArray(val) ? val : val ? [val] : [];
        if (list.length === 0) {
          errors.push({
            field: field.key,
            label: field.label,
            message: `${field.label} requires at least one uploaded ${field.type.toLowerCase()}`,
          });
        }
        break;
      }
      case 'YES_NO': {
        if (val !== 'YES' && val !== 'NO' && val !== true && val !== false) {
          errors.push({
            field: field.key,
            label: field.label,
            message: `${field.label} requires a Yes/No selection`,
          });
        }
        break;
      }
      case 'NUMBER': {
        if (val === undefined || val === null || val === '' || Number.isNaN(Number(val))) {
          errors.push({
            field: field.key,
            label: field.label,
            message: `${field.label} requires a valid numeric value`,
          });
        }
        break;
      }
      case 'TEXT':
      case 'TEXTAREA':
      case 'DATE':
      case 'TIME':
      case 'DATETIME': {
        if (!val || String(val).trim() === '') {
          errors.push({
            field: field.key,
            label: field.label,
            message: `${field.label} is required`,
          });
        }
        break;
      }
      case 'DROPDOWN':
      case 'RADIO': {
        const strVal = val === undefined || val === null ? '' : String(val).trim();
        const opts = Array.isArray(field.options) ? field.options : [];
        if (!strVal) {
          errors.push({
            field: field.key,
            label: field.label,
            message: `${field.label} requires a selection`,
          });
        } else if (opts.length > 0 && !opts.includes(strVal)) {
          errors.push({
            field: field.key,
            label: field.label,
            message: `${field.label} must match one of the allowed options`,
          });
        }
        break;
      }
      case 'EMAIL': {
        const strVal = val === undefined || val === null ? '' : String(val).trim();
        if (!strVal || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(strVal)) {
          errors.push({
            field: field.key,
            label: field.label,
            message: `${field.label} requires a valid email address`,
          });
        }
        break;
      }
      case 'PHONE': {
        const strVal = val === undefined || val === null ? '' : String(val).trim();
        const digits = strVal.replace(/[\s\-()+]/g, '');
        if (!digits || !/^\d{7,15}$/.test(digits)) {
          errors.push({
            field: field.key,
            label: field.label,
            message: `${field.label} requires a valid phone number (7–15 digits)`,
          });
        }
        break;
      }
      case 'URL': {
        const strVal = val === undefined || val === null ? '' : String(val).trim();
        let ok = false;
        if (strVal) {
          try {
            const parsed = new URL(strVal);
            ok = parsed.protocol === 'http:' || parsed.protocol === 'https:';
          } catch {
            ok = false;
          }
        }
        if (!ok) {
          errors.push({
            field: field.key,
            label: field.label,
            message: `${field.label} requires a valid http(s) URL`,
          });
        }
        break;
      }
      case 'CURRENCY': {
        const num = Number(val);
        if (val === undefined || val === null || val === '' || !Number.isFinite(num) || num < 0) {
          errors.push({
            field: field.key,
            label: field.label,
            message: `${field.label} requires a valid non-negative amount`,
          });
        }
        break;
      }
      case 'PERCENTAGE': {
        const num = Number(val);
        if (
          val === undefined ||
          val === null ||
          val === '' ||
          !Number.isFinite(num) ||
          num < 0 ||
          num > 100
        ) {
          errors.push({
            field: field.key,
            label: field.label,
            message: `${field.label} requires a percentage between 0 and 100`,
          });
        }
        break;
      }
      case 'RATING': {
        const num = Number(val);
        if (
          val === undefined ||
          val === null ||
          val === '' ||
          !Number.isFinite(num) ||
          num < 1 ||
          num > 5
        ) {
          errors.push({
            field: field.key,
            label: field.label,
            message: `${field.label} requires a rating between 1 and 5`,
          });
        }
        break;
      }
      case 'MULTISELECT': {
        if (!Array.isArray(val) || val.length === 0) {
          errors.push({
            field: field.key,
            label: field.label,
            message: `${field.label} requires at least one selected option`,
          });
        }
        break;
      }
      case 'CHECKLIST': {
        const expectedItems = Array.isArray(field.options) ? field.options : [];
        const checkedObj = val && typeof val === 'object' ? val : {};
        const missing = expectedItems.filter((opt) => !checkedObj[opt]);
        if (expectedItems.length > 0 && missing.length > 0) {
          errors.push({
            field: field.key,
            label: field.label,
            message: `${field.label} has unchecked mandatory items (${missing.join(', ')})`,
          });
        }
        break;
      }
      default:
        break;
    }
  }

  return errors;
}
