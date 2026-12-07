namespace Aegis.Kms.Domain;

public enum KmsDocumentState
{
    PendingRegistration,
    ReadyForDelivery,
    Available,
    DeliveryFailed,
    Redeemed,
    Revoked,
    Expired,
    Cancelled
}

public enum KmsGrantState
{
    PendingDelivery,
    Available,
    Redeemed,
    Revoked,
    Expired
}

public enum KmsReleaseSessionState
{
    Authorized,
    Revoked,
    Expired
}
