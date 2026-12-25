// Aggregate counts only from the earlier, isolated RC.41 two-site lab.
// The capture has no binding to a customer configuration or a later VE trial.
export const siteHistory=Object.freeze({
 version:'17.5.1.6',build:'0.0.25',proposalVerified:false,
 phases:Object.freeze([
  Object.freeze({phase:'before',east:'available',west:'available',eastReplies:8,westReplies:0}),
  Object.freeze({phase:'outage',east:'offline',west:'available',eastReplies:0,westReplies:8}),
  Object.freeze({phase:'return',east:'available',west:'available',eastReplies:8,westReplies:0})
 ])
});
