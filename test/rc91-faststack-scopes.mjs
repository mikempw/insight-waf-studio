// One bounded validation-only session per TLS direction. These are lab
// inspection scopes, never commit paths or customer-supplied commands.
export const faststackScopes=Object.freeze(['fpclear','fpbridge','fporigin','fpterminating']);
export const transportScopes=Object.freeze([...faststackScopes,'fprepair','fpcontext','fpmodify','fporder','fptcp','fpone','fpside','fpcustom','fpcookie']);
