using System.Collections.Concurrent;
using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using k8s;

namespace OpcUaGdsPush.CertManager.Tests;

/// <summary>
/// A minimal Kubernetes API for <c>certificaterequests.cert-manager.io</c>, put in front of the real client.
/// <see cref="OnRead"/> plays cert-manager and fills in the status.
/// </summary>
internal sealed class FakeCertManager : DelegatingHandler
{
    private const string Prefix = "/apis/cert-manager.io/v1/namespaces/";
    private int _counter;

    public ConcurrentDictionary<string, JsonObject> Requests { get; } = new(StringComparer.Ordinal);

    /// <summary>Names of all requests ever created, in order.</summary>
    public ConcurrentQueue<string> Created { get; } = new();

    /// <summary>Called on every read of a request; may set its <c>status</c>.</summary>
    public Action<JsonObject> OnRead { get; set; } = _ => { };

    public HttpStatusCode? FailCreateWith { get; set; }

    public string FailCreateMessage { get; set; } = "denied";

    public static IKubernetes CreateClient(FakeCertManager handler) =>
        new Kubernetes(new KubernetesClientConfiguration { Host = "http://kubernetes.test" }, handler);

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var response = await HandleAsync(request, cancellationToken);
        response.RequestMessage = request;
        return response;
    }

    private async Task<HttpResponseMessage> HandleAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var path = request.RequestUri!.AbsolutePath;
        if (!path.StartsWith(Prefix, StringComparison.Ordinal))
        {
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        }

        var segments = path[Prefix.Length..].Split('/');
        var name = segments.Length > 2 ? segments[2] : null;

        if (request.Method == HttpMethod.Post)
        {
            if (FailCreateWith is { } status)
            {
                return new HttpResponseMessage(status)
                {
                    ReasonPhrase = status.ToString(),
                    Content = new StringContent(
                        $$"""{"kind":"Status","apiVersion":"v1","status":"Failure","message":"{{FailCreateMessage}}","code":{{(int)status}}}""",
                        System.Text.Encoding.UTF8,
                        "application/json"),
                };
            }

            var body = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellationToken))!.AsObject();
            var metadata = body["metadata"]!.AsObject();
            var generated = metadata["generateName"]!.GetValue<string>() + Interlocked.Increment(ref _counter).ToString("D3", System.Globalization.CultureInfo.InvariantCulture);
            metadata["name"] = generated;
            metadata["creationTimestamp"] = DateTime.UtcNow.AddSeconds(_counter).ToString("yyyy-MM-ddTHH:mm:ssZ", System.Globalization.CultureInfo.InvariantCulture);
            Requests[generated] = body;
            Created.Enqueue(generated);
            return Json(HttpStatusCode.Created, body);
        }

        if (request.Method == HttpMethod.Get && name is null)
        {
            var selector = System.Web.HttpUtility.ParseQueryString(request.RequestUri.Query)["labelSelector"] ?? string.Empty;
            var items = new JsonArray(Requests.Values.Where(r => Matches(r, selector)).Select(r => (JsonNode)r.DeepClone()).ToArray());
            return Json(HttpStatusCode.OK, new JsonObject { ["apiVersion"] = "cert-manager.io/v1", ["kind"] = "CertificateRequestList", ["metadata"] = new JsonObject(), ["items"] = items });
        }

        if (name is null || !Requests.TryGetValue(name, out var resource))
        {
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        }

        if (request.Method == HttpMethod.Get)
        {
            OnRead(resource);
            return Json(HttpStatusCode.OK, resource);
        }

        if (request.Method == HttpMethod.Delete)
        {
            Requests.TryRemove(name, out _);
            return Json(HttpStatusCode.OK, new JsonObject { ["kind"] = "Status", ["apiVersion"] = "v1", ["status"] = "Success" });
        }

        return new HttpResponseMessage(HttpStatusCode.MethodNotAllowed);
    }

    private static bool Matches(JsonObject resource, string selector)
    {
        var labels = resource["metadata"]?["labels"]?.AsObject();
        return selector.Split(',', StringSplitOptions.RemoveEmptyEntries)
            .Select(term => term.Split('=', 2))
            .All(kv => labels?[kv[0]]?.GetValue<string>() == kv[1]);
    }

    private static HttpResponseMessage Json(HttpStatusCode status, JsonNode body) =>
        new(status) { Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json") };
}
