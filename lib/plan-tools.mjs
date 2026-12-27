import {tool} from './studio-mcp.mjs';
const receipt={type:'string',pattern:'^[a-f0-9]{64}$'};
export const planTools={
 status:tool('studio_plan_status','Read the enrolled target journal and any pending recovery.',{},[],true),
 review:tool('studio_plan_review','Inspect the enrolled BIG-IP, validate a supported proposal and its inverse, probe service and issue a review receipt.',{change:{type:'string',minLength:1,maxLength:32000}}),
 deploy:tool('studio_plan_deploy','Recheck a reviewed receipt, commit once and verify the service. Check status before retrying.',{receipt}),
 rollback:tool('studio_plan_rollback','Restore the retained receipt and verify configuration and service.',{receipt})
};
