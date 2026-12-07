using System.IO;
using System.Net.Http;
using Aegis.Application.Abstractions.Authentication;
using Aegis.Application.Abstractions.Documents;
using Aegis.Application.Documents;
using Aegis.Infrastructure.Authentication;
using Aegis.Infrastructure.Authentication.WindowsHello;
using Aegis.Infrastructure.Cryptography;
using Aegis.Infrastructure.Cryptography.Recipients;
using Aegis.Application.Abstractions.Cryptography;
using Aegis.Infrastructure.Documents;
using Aegis.Infrastructure.Messaging.Matrix;
using Aegis.Infrastructure.Messaging;
using Aegis.Infrastructure.Messaging.WebView2;
using Aegis.Application.Abstractions.Messaging;
using Aegis.Application.Messaging;
using Aegis.Application.Abstractions.SecureFiles;
using Aegis.Infrastructure.SecureFiles;
using Aegis.Application.SecureFiles;

namespace Aegis.App.Composition;

public sealed class AppCompositionRoot
{
    private AppCompositionRoot(
        IAuthenticationService authenticationService,
        ISessionState sessionState,
        IProtectedActionGate protectedActionGate,
        ISecureDocumentService secureDocumentService,
        IAttachmentEnvelopeCodec attachmentEnvelopeCodec,
        IAttachmentPreparationService attachmentPreparationService,
        IMultiRecipientAttachmentPreparationService multiRecipientAttachmentPreparationService,
        IReceivedAttachmentService receivedAttachmentService,
        IReceivedAttachmentFileService receivedAttachmentFileService,
        IOutboundAttachmentService outboundAttachmentService,
        IRecipientCertificateTrustStore recipientCertificateTrustStore,
        IRecipientCertificateEnrollmentService recipientCertificateEnrollmentService,
        IRecipientKeyEnvelopeService recipientKeyEnvelopeService,
        ILocalRecipientProfileProvider localRecipientProfileProvider,
        IMessengerConfigurationProvider messengerConfigurationProvider,
        IMessengerProfilePathProvider messengerProfilePathProvider,
        IExternalLinkPolicy externalLinkPolicy,
        IMessengerHostService messengerHostService,
        IProtectedAttachmentExchangeStore protectedAttachmentExchangeStore,
        IKmsSessionManager kmsSessionManager,
        IProtectedFileWorkflow? protectedFileWorkflow,
        IDocumentTextPreviewService documentTextPreviewService, IRecipientIdentityEnrollment? recipientEnrollment)
    {
        AuthenticationService = authenticationService;
        SessionState = sessionState;
        ProtectedActionGate = protectedActionGate;
        SecureDocumentService = secureDocumentService;
        AttachmentEnvelopeCodec = attachmentEnvelopeCodec;
        AttachmentPreparationService = attachmentPreparationService;
        MultiRecipientAttachmentPreparationService = multiRecipientAttachmentPreparationService;
        ReceivedAttachmentService = receivedAttachmentService;
        ReceivedAttachmentFileService = receivedAttachmentFileService;
        OutboundAttachmentService = outboundAttachmentService;
        RecipientCertificateTrustStore = recipientCertificateTrustStore;
        RecipientCertificateEnrollmentService = recipientCertificateEnrollmentService;
        RecipientKeyEnvelopeService = recipientKeyEnvelopeService;
        LocalRecipientProfileProvider = localRecipientProfileProvider;
        MessengerConfigurationProvider = messengerConfigurationProvider;
        MessengerProfilePathProvider = messengerProfilePathProvider;
        ExternalLinkPolicy = externalLinkPolicy;
        MessengerHostService = messengerHostService;
        ProtectedAttachmentExchangeStore = protectedAttachmentExchangeStore;
        KmsSessionManager = kmsSessionManager;
        ProtectedFileWorkflow = protectedFileWorkflow;
        DocumentTextPreviewService = documentTextPreviewService;
        RecipientEnrollment = recipientEnrollment;
        var options = KmsRuntimeOptions.FromEnvironment();
        HttpClient? deviceHttp = options.IsConfigured && options.BaseUri!.AbsoluteUri.TrimEnd('/') == "http://127.0.0.1:18081"
            ? new HttpClient(new HttpClientHandler { AllowAutoRedirect = false })
                { BaseAddress = options.BaseUri, Timeout = TimeSpan.FromSeconds(15) } : null;
        DeviceAccess = new HttpDeviceAccessService(deviceHttp,
            new WindowsHelloDeviceAccessKey(new WpfApplicationTerminationService()), kmsSessionManager, recipientEnrollment);
    }

    public IAuthenticationService AuthenticationService { get; }

    public ISessionState SessionState { get; }

    public IProtectedActionGate ProtectedActionGate { get; }

    public ISecureDocumentService SecureDocumentService { get; }

    public IAttachmentEnvelopeCodec AttachmentEnvelopeCodec { get; }

    public IAttachmentPreparationService AttachmentPreparationService { get; }

    public IMultiRecipientAttachmentPreparationService MultiRecipientAttachmentPreparationService { get; }

    public IReceivedAttachmentService ReceivedAttachmentService { get; }

    public IReceivedAttachmentFileService ReceivedAttachmentFileService { get; }

    public IOutboundAttachmentService OutboundAttachmentService { get; }

    public IRecipientKeyEnvelopeService RecipientKeyEnvelopeService { get; }

    public IRecipientCertificateTrustStore RecipientCertificateTrustStore { get; }

    public IRecipientCertificateEnrollmentService RecipientCertificateEnrollmentService { get; }

    public ILocalRecipientProfileProvider LocalRecipientProfileProvider { get; }

    public IMessengerConfigurationProvider MessengerConfigurationProvider { get; }

    public IMessengerProfilePathProvider MessengerProfilePathProvider { get; }

    public IExternalLinkPolicy ExternalLinkPolicy { get; }

    public IMessengerHostService MessengerHostService { get; }
    public IProtectedAttachmentExchangeStore ProtectedAttachmentExchangeStore { get; }
    public IKmsSessionManager KmsSessionManager { get; }
    public IProtectedFileWorkflow? ProtectedFileWorkflow { get; }
    public IDocumentTextPreviewService DocumentTextPreviewService { get; }
    public IDocumentPagePreviewService DocumentPagePreviewService { get; } = new WindowsPdfPagePreviewService();
    public IRecipientIdentityEnrollment? RecipientEnrollment { get; }
    public IDeviceAccessService DeviceAccess { get; }

    public static AppCompositionRoot Create()
    {
        var sessionState = new InMemorySessionState();
        var authenticationService = new WindowsHelloAuthenticationService();
        var terminationService = new WpfApplicationTerminationService();
        var protectedActionGate = new ProtectedActionGate(authenticationService, terminationService);
        var formatDetector = new BasicDocumentFormatDetector();
        var contentReader = new FileSystemDocumentContentReader(formatDetector);
        var secureRandomProvider = new DotNetSecureRandomProvider();
        var cryptographyService = new AesGcmCryptographyService(secureRandomProvider);
        var keyManagementService = new InMemoryKeyManagementService(secureRandomProvider);
        var messengerConfigurationProvider = new StaticMessengerConfigurationProvider();
        var messengerConfiguration = StaticMessengerConfigurationProvider.CreateDevelopmentDefaults();
        var messengerProfilePathProvider = new LocalMessengerProfilePathProvider();
        var externalLinkPolicy = new DefaultExternalLinkPolicy(messengerConfiguration);
        var messengerHostService = new WebView2MessengerHostService(
            messengerConfigurationProvider,
            externalLinkPolicy);
        var protectedAttachmentExchangeStore = new ProtectedAttachmentExchangeStore(
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "AegisSandbox", "Messenger", "ProtectedExchange"),
            externalLinkPolicy,
            new SecurePackageV3Codec());
        var kmsOptions = KmsRuntimeOptions.FromEnvironment();
        HttpClient? kmsSessionHttp = null;
        if (kmsOptions.IsConfigured)
            kmsSessionHttp = new HttpClient { BaseAddress = kmsOptions.BaseUri };
        var kmsSessionManager = new InMemoryHttpKmsSessionManager(kmsSessionHttp);
        var recipientKeys = new LocalRecipientKeyStore(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "AegisSandbox", "Security", "RecipientKeys"), () => kmsSessionManager.AccountId);
        IRecipientIdentityEnrollment? recipientEnrollment = kmsOptions.IsConfigured
            ? new HttpRecipientIdentityEnrollment(new HttpClient { BaseAddress = kmsOptions.BaseUri }, kmsSessionManager, recipientKeys, protectedActionGate)
            : null;
        IProtectedFileWorkflow? protectedFileWorkflow = null;
        if (kmsOptions.IsConfigured)
        {
            var kmsPolicyHttp = new HttpClient { BaseAddress = kmsOptions.BaseUri };
            var kmsClient = new HttpKmsPolicyClient(kmsPolicyHttp, kmsSessionManager, kmsOptions.AllowLoopbackHttp,
                new PinnedRecipientKeyTrust(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "AegisSandbox", "Security", "RecipientPins")));
            var packageCodec = new SecurePackageV3Codec();
            var innerCodec = new InnerDocumentPayloadCodec();
            var preparation = new V3ProtectedPackagePreparationService(kmsClient,
                new RsaOaepRecipientDataKeyWrapper(), new DocumentDataKeyFactory(secureRandomProvider), secureRandomProvider,
                innerCodec, packageCodec);
            var sendWorkflow = new PrepareProtectedDocumentWorkflow(protectedActionGate, preparation,
                protectedAttachmentExchangeStore, kmsClient);
            var openWorkflow = new OpenProtectedDocumentWorkflow(packageCodec, protectedActionGate, kmsClient,
                new V3SecurePackageOpener(packageCodec, innerCodec, recipientKeys));
            protectedFileWorkflow = new ProtectedFileWorkflow(new FileProtectedFileContentSource(), sendWorkflow, openWorkflow, kmsClient, packageCodec);
        }

        var secureDocumentService = new SecureDocumentService(
            protectedActionGate,
            contentReader,
            cryptographyService,
            keyManagementService);
        var attachmentEnvelopeCodec = new JsonAttachmentEnvelopeCodec();
        var recipientCertificateTrustStore = new DpapiRecipientCertificateTrustStore(
            Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "AegisSandbox",
                "Security",
                "recipient-trust.dat"));
        var recipientCertificateProvider = new WindowsCertificateStoreRecipientCertificateProvider();
        var recipientCertificateEnrollmentService = new RecipientCertificateEnrollmentService(
            protectedActionGate,
            recipientCertificateProvider,
            recipientCertificateTrustStore);
        var recipientKeyEnvelopeService = new RsaOaepRecipientKeyEnvelopeService(
            recipientCertificateProvider,
            recipientCertificateTrustStore);
        var localRecipientProfileProvider = new LocalRecipientProfileProvider(
            Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "AegisSandbox", "Security", "local-recipient-profile.dat"),
            protectedActionGate,
            recipientCertificateProvider);
        var receivedAttachmentService = new ReceivedAttachmentService(
            attachmentEnvelopeCodec,
            protectedActionGate,
            recipientKeyEnvelopeService,
            cryptographyService);
        var multiRecipientPreparationService = new MultiRecipientAttachmentPreparationService(
            secureDocumentService,
            keyManagementService,
            recipientKeyEnvelopeService,
            attachmentEnvelopeCodec);

        return new AppCompositionRoot(
            authenticationService,
            sessionState,
            protectedActionGate,
            secureDocumentService,
            attachmentEnvelopeCodec,
            new AttachmentPreparationService(secureDocumentService, attachmentEnvelopeCodec),
            multiRecipientPreparationService,
            receivedAttachmentService,
            new ReceivedAttachmentFileService(
                new FileAttachmentContentReader(),
                localRecipientProfileProvider,
                receivedAttachmentService),
            new OutboundAttachmentService(
                multiRecipientPreparationService,
                new EncryptedAttachmentHandoffService()),
            recipientCertificateTrustStore,
            recipientCertificateEnrollmentService,
            recipientKeyEnvelopeService,
            localRecipientProfileProvider,
            messengerConfigurationProvider,
            messengerProfilePathProvider,
            externalLinkPolicy,
            messengerHostService,
            protectedAttachmentExchangeStore,
            kmsSessionManager,
            protectedFileWorkflow,
            new DocumentTextPreviewService(), recipientEnrollment);
    }
}
