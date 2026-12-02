namespace DropPorter.Wpf;

internal sealed class ReceiveOfferDecision
{
    private (string Offer, OfferDecision Decision)? pending;

    internal OfferDecision? Submit(string offer, OfferDecision decision, bool busy)
    {
        if (!busy) return decision;
        if (pending?.Offer != offer) pending = (offer, decision);
        return null;
    }

    internal OfferDecision? TakePending(string offer, DateTimeOffset? expiration, DateTimeOffset now, bool closing)
    {
        var queued = pending;
        pending = null;
        return !closing && queued is { } response && response.Offer == offer && expiration > now
            ? response.Decision : null;
    }
}
