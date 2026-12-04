using System.Net;
using k8s.Autorest;
using KubeOps.Abstractions.Events;
using KubeOps.Abstractions.Rbac;
using KubeOps.Abstractions.Reconciliation;
using KubeOps.Abstractions.Reconciliation.Controller;
using KubeOps.KubernetesClient;
using OpcUaGdsPush.Operator.Entities;
using OpcUaGdsPush.Operator.Reconciliation;

namespace OpcUaGdsPush.Operator.Controllers;

/// <summary>Runs the reconciler for <see cref="V1Alpha1OpcUaServer"/> resources and writes status and events.</summary>
[EntityRbac(typeof(V1Alpha1OpcUaServer), Verbs = RbacVerb.Get | RbacVerb.List | RbacVerb.Watch | RbacVerb.Update | RbacVerb.Patch)]
[GenericRbac(Groups = [V1Alpha1OpcUaServer.Group], Resources = ["opcuaservers/status"], Verbs = RbacVerb.Get | RbacVerb.Update | RbacVerb.Patch)]
[GenericRbac(Groups = ["cert-manager.io"], Resources = ["certificaterequests"], Verbs = RbacVerb.Create | RbacVerb.Get | RbacVerb.List | RbacVerb.Delete)]
[GenericRbac(Groups = [""], Resources = ["secrets", "configmaps"], Verbs = RbacVerb.Get)]
[GenericRbac(Groups = [""], Resources = ["events"], Verbs = RbacVerb.Create | RbacVerb.Patch | RbacVerb.Get | RbacVerb.List)]
[GenericRbac(Groups = ["coordination.k8s.io"], Resources = ["leases"], Verbs = RbacVerb.All)]
internal sealed class OpcUaServerController(
    OpcUaServerReconciler reconciler,
    IKubernetesClient client,
    EventPublisher publishEvent) : IEntityController<V1Alpha1OpcUaServer>
{
    public async Task<ReconciliationResult<V1Alpha1OpcUaServer>> ReconcileAsync(
        V1Alpha1OpcUaServer entity, CancellationToken cancellationToken)
    {
        var outcome = await reconciler.ReconcileAsync(entity, cancellationToken).ConfigureAwait(false);
        entity.Status = outcome.Status;
        try
        {
            entity = await client.UpdateStatusAsync(entity, cancellationToken).ConfigureAwait(false);
        }
        catch (HttpOperationException ex) when (ex.Response.StatusCode == HttpStatusCode.Conflict)
        {
            // The resource changed meanwhile; the next reconcile sees the new version.
            return ReconciliationResult<V1Alpha1OpcUaServer>.Failure(
                entity, "The resource changed while it was reconciled.", ex, TimeSpan.FromSeconds(5));
        }

        foreach (var item in outcome.Events)
        {
            await publishEvent(entity, item.Reason, item.Message, item.Warning ? EventType.Warning : EventType.Normal, cancellationToken)
                .ConfigureAwait(false);
        }

        return ReconciliationResult<V1Alpha1OpcUaServer>.Success(entity, outcome.RequeueAfter);
    }

    /// <summary>Nothing to clean up: CertificateRequests are owned by the resource and the device certificate expires on its own.</summary>
    public Task<ReconciliationResult<V1Alpha1OpcUaServer>> DeletedAsync(V1Alpha1OpcUaServer entity, CancellationToken cancellationToken) =>
        Task.FromResult(ReconciliationResult<V1Alpha1OpcUaServer>.Success(entity));
}
