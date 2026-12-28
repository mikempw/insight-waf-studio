// Replayable code only. Receipt contents and credentials never enter history.
const {proxyActivities,CancellationScope}=require('@temporalio/workflow');
const {dispatch}=proxyActivities({startToCloseTimeout:'10 minutes',scheduleToCloseTimeout:'11 minutes',heartbeatTimeout:'30 seconds',
 retry:{maximumAttempts:1}});
const {reconcile}=proxyActivities({startToCloseTimeout:'30 seconds',
 retry:{initialInterval:'2 seconds',maximumInterval:'1 minute'}});
exports.studioDeliveryV1=async function studioDeliveryV1(){
 // An activity can have applied the change before a timeout or cancellation.
 // Reconciliation only reads Studio's durable record. Never replay the write.
 try{await dispatch()}catch{}
 return CancellationScope.nonCancellable(()=>reconcile());
};
