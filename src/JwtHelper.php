<?php declare(strict_types=1);

namespace Lohres\JwtHelper;

use DateTimeImmutable;
use InvalidArgumentException;
use Jose\Component\Checker\AlgorithmChecker;
use Jose\Component\Checker\AudienceChecker;
use Jose\Component\Checker\ClaimCheckerManager;
use Jose\Component\Checker\ExpirationTimeChecker;
use Jose\Component\Checker\HeaderCheckerManager;
use Jose\Component\Checker\IssuedAtChecker;
use Jose\Component\Checker\NotBeforeChecker;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWK;
use Jose\Component\Signature\Algorithm\HS256;
use Jose\Component\Signature\JWS;
use Jose\Component\Signature\JWSTokenSupport;
use Jose\Component\Signature\JWSVerifier;
use Jose\Component\Signature\Serializer\CompactSerializer;
use Jose\Component\Signature\Serializer\JWSSerializerManager;
use JsonException;
use Lcobucci\Clock\FrozenClock;
use Psr\Log\LoggerInterface;
use RuntimeException;
use Throwable;

/**
 * Class JwtHelper
 * Helper class for JWT verification.
 * @package Lohres\JwtHelper
 */
class JwtHelper
{
    public const string APP_NAME = "appName";
    public const string KEYS_PATH = "keysPath";
    private const string CLAIM_ISS = "iss";
    private const string CLAIM_SUB = "sub";
    private const string CLAIM_AUD = "aud";
    private const string CLAIM_EXP = "exp";
    private const string CLAIM_IAT = "iat";
    private const string CLAIM_NBF = "nbf";
    private const array REQUIRED_CLAIMS = [
        self::CLAIM_ISS,
        self::CLAIM_SUB,
        self::CLAIM_AUD,
        self::CLAIM_EXP,
        self::CLAIM_IAT,
        self::CLAIM_NBF,
    ];
    private array $config {
        get {
            return $this->config;
        }
        set {
            $this->config = $value;
        }
    }
    private ?LoggerInterface $logger {
        get {
            return $this->logger;
        }
        set {
            $this->logger = $value;
        }
    }

    /**
     * @param array $config
     * @param LoggerInterface|null $logger
     */
    public function __construct(array $config, ?LoggerInterface $logger = null)
    {
        $this->config = $config;
        $this->logger = $logger;
        $this->logger?->debug(message: "JwtHelper initialized");
    }

    /**
     * @param string $token
     * @return array
     * @throws InvalidArgumentException
     * @throws JsonException
     * @throws RuntimeException
     */
    public function checkToken(string $token): array
    {
        $this->logger?->debug(message: "check token", context: ["tokenLength" => strlen($token)]);
        $jws = $this->getTokenData(token: $token);
        if (
            !$this->checkHeader(jws: $jws) ||
            !$this->verifyToken(jws: $jws) ||
            !$this->checkClaim(jws: $jws)
        ) {
            $this->logger?->debug(message: "token not valid");
            throw new RuntimeException(message: "Forbidden", code: 403);
        }
        return json_decode(json: $jws->getPayload(), associative: true, flags: JSON_THROW_ON_ERROR);
    }

    /**
     * @param JWS $jws
     * @return bool
     * @throws RuntimeException
     */
    private function checkClaim(JWS $jws): bool
    {
        $this->checkConfig();
        try {
            $clock = new FrozenClock(now: new DateTimeImmutable(datetime: "now"));
            $claims = json_decode(json: $jws->getPayload(), associative: true, flags: JSON_THROW_ON_ERROR);
            $claimCheckerManager = new ClaimCheckerManager(checkers: [
                new IssuedAtChecker(clock: $clock),
                new NotBeforeChecker(clock: $clock),
                new ExpirationTimeChecker(clock: $clock),
                new AudienceChecker(audience: $this->getAppName())
            ]);
            $this->logger?->debug(message: "check claim");
            $claimCheckerManager->check(
                claims: $claims,
                mandatoryClaims: self::REQUIRED_CLAIMS
            );
            return true;
        } catch (Throwable $exception) {
            $this->logger?->error(message: $exception->getMessage(), context: [$exception->getTrace()]);
        }
        return false;
    }

    /**
     * @return void
     * @throws RuntimeException
     */
    private function checkConfig(): void
    {
        $this->logger?->debug(message: "check config");
        $this->getAppName();
        $this->getKeysPath();
    }

    /**
     * @param JWS $jws
     * @return bool
     */
    private function checkHeader(JWS $jws): bool
    {
        try {
            $headerCheckerManager = new HeaderCheckerManager(
                checkers: [new AlgorithmChecker(supportedAlgorithms: ["HS256"])],
                tokenTypes: [new JWSTokenSupport()]
            );
            $this->logger?->debug(message: "check header");
            $headerCheckerManager->check(jwt: $jws, index: 0);
            return true;
        } catch (Throwable $exception) {
            $this->logger?->error(message: $exception->getMessage(), context: [$exception->getTrace()]);
        }
        return false;
    }

    /**
     * @param string $token
     * @return JWS
     * @throws InvalidArgumentException
     */
    private function getTokenData(string $token): JWS
    {
        $this->logger?->debug(message: "deserialize token", context: ["tokenLength" => strlen($token)]);
        return new JWSSerializerManager(serializers: [new CompactSerializer()])->unserialize(input: $token);
    }

    /**
     * @param JWS $jws
     * @return bool
     * @throws JsonException
     * @throws RuntimeException
     */
    private function verifyToken(JWS $jws): bool
    {
        $this->checkConfig();
        $this->logger?->debug(message: "verify token data");
        $key = $this->getKeysPath() . DIRECTORY_SEPARATOR . $this->getAppName() . ".cache";
        if (!is_file(filename: $key)) {
            throw new RuntimeException(message: "jwt key file not found");
        }
        if (!is_readable(filename: $key)) {
            throw new RuntimeException(message: "jwt key file is not readable");
        }

        $content = file_get_contents(filename: $key);
        if ($content === false) {
            throw new RuntimeException(message: "failed to read jwt key file");
        }

        try {
            $jwk = JWK::createFromJson(json: $content);
            return new JWSVerifier(
                signatureAlgorithmManager: new AlgorithmManager(algorithms: [new HS256()])
            )->verifyWithKey(jws: $jws, jwk: $jwk, signature: 0);
        } catch (Throwable $exception) {
            $this->logger?->error(message: "token verification failed", context: ["error" => $exception->getMessage()]);
        }
        return false;
    }

    /**
     * @return string
     */
    private function getAppName(): string
    {
        $appName = $this->config[self::APP_NAME] ?? null;
        if (!is_string($appName) || $appName === "") {
            throw new RuntimeException(message: "config for jwt invalid: appName");
        }
        return $appName;
    }

    /**
     * @return string
     */
    private function getKeysPath(): string
    {
        $keysPath = $this->config[self::KEYS_PATH] ?? null;
        if (!is_string($keysPath) || $keysPath === "") {
            throw new RuntimeException(message: "config for jwt invalid: keysPath");
        }
        return $keysPath;
    }
}
