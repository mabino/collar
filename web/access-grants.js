// Both browser viewers and CLI hosts verify the same delegation chain back to the pinned owner.
export async function verifyGrant(owner, record, roomId, verifySignature, kidFor) {
  function parse(row) {
    if (typeof row?.statement !== 'string') return null;
    const fields = row.statement.split('|');
    const [version, room, subject, revision, issued, expires, role, id, issuer, parentId] = fields;
    if (version !== 'collar-access-v1' || room !== roomId || !/^[\w-]{43}$/.test(subject) ||
        !/^[1-9]\d{0,8}$/.test(revision) || !/^\d{13}$/.test(issued) || !/^(0|\d{13})$/.test(expires) ||
        (Number(expires) && Number(expires) <= Number(issued)) ||
        !['operator', 'coowner', 'revoked'].includes(role) || !/^[\w-]{22}$/.test(id)) return null;
    if (fields.length !== 8 && !(fields.length === 10 && /^[\w-]{43}$/.test(issuer) &&
        /^[\w-]{22}$/.test(parentId) && issuer !== subject && role !== 'coowner')) return null;
    return { subject, revision: Number(revision), issued: Number(issued), expires: Number(expires), role, id, issuer, parentId };
  }

  try {
    const grant = parse(record);
    if (!grant) return null;
    let signer = owner;
    if (grant.issuer) {
      const parent = parse(record.parent);
      if (!parent || parent.issuer || parent.role !== 'coowner' || parent.subject !== grant.issuer ||
          parent.id !== grant.parentId ||
          (parent.expires && grant.role !== 'revoked' && (!grant.expires || grant.expires > parent.expires)) ||
          !await verifySignature(owner, record.parent)) return null;
      // Callers check issued/expires at use time. Retain expired records for revision checks.
      grant.issued = Math.max(grant.issued, parent.issued);
      signer = grant.issuer;
      if (typeof owner === 'object') {
        const keys = record.keys;
        if (!keys || await kidFor(keys.ed, keys.pq) !== grant.issuer) return null;
        signer = keys;
      }
    }
    if (!await verifySignature(signer, record)) return null;
    if (record.management) {
      const management = parse(record.management);
      if (!management || management.issuer || management.role !== 'coowner' ||
          record.management.statement.replace('|coowner|', '|operator|') !== record.statement ||
          !await verifySignature(owner, record.management)) return null;
      return management;
    }
    return grant;
  } catch { return null; }
}
