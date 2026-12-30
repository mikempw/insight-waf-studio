// Fixed validation-only diagnostics for a /Common PTY on the two lab VEs.
// F5's TMSH 17.0 ltm rule reference documents editor-only creation.
// Keep the quoted forms as negative controls. They are never a proposal
// to change the rule compiler, execute arbitrary Tcl or invoke the editor.
// https://docs.f5.com/cli/tmsh-reference/17.0.0/modules/ltm/ltm_rule/
// https://docs.f5.com/cli/tmsh-reference/17.0.0/modules/sys/sys_application_template/

const rule='create ltm rule ',hook='"when HTTP_REQUEST { return }"';
const removeRule='delete ltm rule /Common/qa_rule';
const template='create sys application template /Common/qa_template description qa';
const removeTemplate='delete sys application template /Common/qa_template';
const cases=Object.freeze([
 ['irule-quoted',rule+'/Common/qa_rule '+hook,removeRule],
 ['irule-local',rule+'qa_rule '+hook,removeRule],
 ['template',template,removeTemplate],
 ['template-module',template+' requires-modules add { ltm }',removeTemplate],
 ['template-version',template+' requires-bigip-version-min 17.5.1.6 requires-bigip-version-max 17.5.1.6',removeTemplate]
].map(row=>Object.freeze(row)));

// Each row must start absent in a fresh, discarded transaction. Never mix
// rows or attempt a combined inverse after an unconfirmed forward result.
export function ruleRemedies(){
 if(arguments.length)throw Error('RULE_REMEDY_SCOPE');
 return cases;
}
