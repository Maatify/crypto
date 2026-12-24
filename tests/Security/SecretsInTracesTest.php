<?php

declare(strict_types=1);

namespace Maatify\Crypto\Tests\Security;

use Closure;
use DateTimeImmutable;
use Maatify\Crypto\DX\CryptoContextFactory;
use Maatify\Crypto\DX\CryptoDirectFactory;
use Maatify\Crypto\DX\CryptoProvider;
use Maatify\Crypto\HKDF\HKDFContext;
use Maatify\Crypto\HKDF\HKDFKeyDeriver;
use Maatify\Crypto\HKDF\HKDFPolicy;
use Maatify\Crypto\HKDF\HKDFService;
use Maatify\Crypto\KeyRotation\CryptoKeyInterface;
use Maatify\Crypto\KeyRotation\DTO\CryptoKeyDTO;
use Maatify\Crypto\KeyRotation\DTO\KeyRotationStateDTO;
use Maatify\Crypto\KeyRotation\KeyProviderInterface;
use Maatify\Crypto\KeyRotation\KeyRotationService;
use Maatify\Crypto\KeyRotation\KeyStatusEnum;
use Maatify\Crypto\KeyRotation\Policy\StrictSingleActiveKeyPolicy;
use Maatify\Crypto\KeyRotation\Providers\InMemoryKeyProvider;
use Maatify\Crypto\Password\DTO\ArgonPolicyDTO;
use Maatify\Crypto\Password\PasswordHasher;
use Maatify\Crypto\Password\Pepper\PasswordPepperProviderInterface;
use Maatify\Crypto\Reversible\Algorithms\Aes256GcmAlgorithm;
use Maatify\Crypto\Reversible\DTO\ReversibleCryptoMetadataDTO;
use Maatify\Crypto\Reversible\Registry\ReversibleCryptoAlgorithmRegistry;
use Maatify\Crypto\Reversible\ReversibleCryptoAlgorithmEnum;
use Maatify\Crypto\Reversible\ReversibleCryptoService;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use ReflectionClass;
use ReflectionParameter;
use RuntimeException;
use SensitiveParameter;
use SensitiveParameterValue;
use stdClass;
use Throwable;
use TypeError;

/**
 * Secrets passed to the library must not reach exception traces, even when PHP records arguments.
 */
final class SecretsInTracesTest extends TestCase
{
    private const SECRET = 'SYNTHETIC-SECRET-0123456789abcde';
    private const SHORT_SECRET = 'SYNTHETIC-SECRET';

    private string|false $ignoreArgs = false;
    private string|false $maxLength = false;

    protected function setUp(): void
    {
        $this->ignoreArgs = ini_set('zend.exception_ignore_args', '0');
        $this->maxLength = ini_set('zend.exception_string_param_max_len', '1000');
    }

    protected function tearDown(): void
    {
        ini_set('zend.exception_ignore_args', (string) $this->ignoreArgs);
        ini_set('zend.exception_string_param_max_len', (string) $this->maxLength);
    }

    #[DataProvider('failingCalls')]
    public function testSecretIsAbsentFromTheWholeExceptionChain(Closure $call): void
    {
        $exception = null;

        try {
            $call();
        } catch (Throwable $exception) {
        }

        self::assertNotNull($exception, 'The call must fail to produce a trace.');
        self::assertStringNotContainsString(self::SHORT_SECRET, (string) $exception);

        $libraryFrames = 0;
        for ($current = $exception; $current !== null; $current = $current->getPrevious()) {
            foreach ($current->getTrace() as $frame) {
                $class = $frame['class'] ?? '';
                if (! str_starts_with($class, 'Maatify\\Crypto\\') || str_starts_with($class, __NAMESPACE__)) {
                    continue;
                }

                $libraryFrames++;
                $arguments = $frame['args'] ?? null;
                self::assertNotNull($arguments, 'PHP must record arguments for this test to be valid.');
                self::assertFalse(
                    $this->containsSecret($arguments),
                    $class . '::' . $frame['function'] . '() exposes a secret argument.'
                );
            }
        }

        self::assertGreaterThan(0, $libraryFrames);
    }

    /**
     * @return iterable<string, array{Closure(): mixed}>
     */
    public static function failingCalls(): iterable
    {
        $metadata = new ReversibleCryptoMetadataDTO(str_repeat('i', 12), str_repeat('t', 16));

        yield 'HKDF root key is too short' => [
            static fn () => (new HKDFService())->deriveKey(self::SHORT_SECRET, new HKDFContext('test:v1'), 32),
        ];
        yield 'HKDF output length is invalid' => [
            static fn () => (new HKDFService())->deriveKey(self::SECRET, new HKDFContext('test:v1'), 65),
        ];
        yield 'AES encryption key has a wrong length' => [
            static fn () => (new Aes256GcmAlgorithm())->encrypt(self::SECRET, self::SHORT_SECRET),
        ];
        yield 'AES decryption key has a wrong length' => [
            static fn () => (new Aes256GcmAlgorithm())->decrypt('cipher', self::SHORT_SECRET, $metadata),
        ];
        yield 'AES authentication fails' => [
            static fn () => (new Aes256GcmAlgorithm())->decrypt('cipher', self::SECRET, $metadata),
        ];
        yield 'service encryption fails' => [
            static fn () => self::service(self::SHORT_SECRET)->encrypt(self::SECRET),
        ];
        yield 'service receives tampered data' => [
            static fn () => self::service(self::SECRET)
                ->decrypt('cipher', 'k1', ReversibleCryptoAlgorithmEnum::AES_256_GCM, $metadata),
        ];
        yield 'service has no active key' => [
            static fn () => new ReversibleCryptoService(
                new ReversibleCryptoAlgorithmRegistry(),
                ['k1' => self::SECRET],
                'missing',
                ReversibleCryptoAlgorithmEnum::AES_256_GCM
            ),
        ];
        yield 'password cannot be hashed without a pepper' => [
            static fn () => self::hasher()->hash(self::SECRET),
        ];
        yield 'password cannot be verified without a pepper' => [
            static fn () => self::hasher()->verify(self::SECRET, 'stored-hash'),
        ];
        yield 'stored hash cannot be verified without a pepper' => [
            static fn () => self::hasher()->verify('plain', self::SECRET),
        ];
        yield 'key provider has no active key' => [
            static fn () => new InMemoryKeyProvider([self::inactiveKey()]),
        ];
        yield 'policy finds no active key' => [
            static fn () => (new StrictSingleActiveKeyPolicy())->encryptionKey(self::provider()),
        ];
        yield 'policy does not find a decryption key' => [
            static fn () => (new StrictSingleActiveKeyPolicy())->decryptionKey(self::provider(), 'missing'),
        ];
    }

    /**
     * A wrong type in one argument makes PHP record the others, even if the constructor never throws.
     *
     * @param class-string $class
     * @param list<mixed> $arguments
     */
    #[DataProvider('mistypedConstructorCalls')]
    public function testTypeErrorDoesNotExposeAnObjectThatHoldsSecrets(string $class, array $arguments): void
    {
        self::assertTrue($this->containsSecret($arguments), 'The arguments must hold the secret.');

        try {
            (new ReflectionClass($class))->newInstanceArgs($arguments);
            self::fail('The constructor must reject the wrong type.');
        } catch (TypeError $error) {
            $frame = $error->getTrace()[0];
            self::assertSame([$class, '__construct'], [$frame['class'] ?? null, $frame['function']]);
            self::assertCount(count($arguments), $frame['args'] ?? []);
            self::assertFalse($this->containsSecret($frame['args'] ?? []));
        }
    }

    /**
     * @return iterable<string, array{class-string, list<mixed>}>
     */
    public static function mistypedConstructorCalls(): iterable
    {
        $wrong = new stdClass();
        $key = new CryptoKeyDTO('k1', self::SECRET, KeyStatusEnum::ACTIVE, new DateTimeImmutable('@0'));
        $provider = new InMemoryKeyProvider([$key]);
        $rotation = new KeyRotationService($provider, new StrictSingleActiveKeyPolicy());
        $registry = new ReversibleCryptoAlgorithmRegistry();
        $pepper = new class (self::SECRET) implements PasswordPepperProviderInterface {
            public function __construct(private readonly string $pepper)
            {
            }

            public function getPepper(): string
            {
                return $this->pepper;
            }
        };

        yield 'key material' => [CryptoKeyDTO::class, ['k1', self::SECRET, $wrong, new DateTimeImmutable('@0')]];
        yield 'key provider' => [KeyRotationService::class, [$provider, $wrong]];
        yield 'active key' => [KeyRotationStateDTO::class, [$key, $wrong, []]];
        yield 'inactive keys' => [KeyRotationStateDTO::class, [$wrong, [$key], []]];
        yield 'retired keys' => [KeyRotationStateDTO::class, [$wrong, [], [$key]]];
        yield 'context factory rotation' => [CryptoContextFactory::class, [$rotation, $wrong, $registry]];
        yield 'direct factory rotation' => [CryptoDirectFactory::class, [$rotation, $wrong]];
        yield 'context factory' => [
            CryptoProvider::class,
            [new CryptoContextFactory($rotation, new HKDFService(), $registry), $wrong],
        ];
        yield 'direct factory' => [CryptoProvider::class, [$wrong, new CryptoDirectFactory($rotation, $registry)]];
        yield 'pepper provider' => [PasswordHasher::class, [$pepper, $wrong]];
    }

    /**
     * Covers parameters whose method cannot fail on its own.
     *
     * @param array{class-string, string} $method
     */
    #[DataProvider('secretParameters')]
    public function testSecretParameterIsMarkedSensitive(array $method, string $parameter): void
    {
        self::assertCount(
            1,
            (new ReflectionParameter($method, $parameter))->getAttributes(SensitiveParameter::class)
        );
    }

    /**
     * @return iterable<string, array{array{class-string, string}, string}>
     */
    public static function secretParameters(): iterable
    {
        yield 'HKDF policy root key' => [[HKDFPolicy::class, 'assertValidRootKey'], 'rootKey'];
        yield 'HKDF deriver root key' => [[HKDFKeyDeriver::class, 'derive'], 'rootKey'];
        yield 'stored password hash' => [[PasswordHasher::class, 'needsRehash'], 'storedHash'];
        yield 'key material' => [[CryptoKeyDTO::class, '__construct'], 'material'];
    }

    private static function service(string $key): ReversibleCryptoService
    {
        $registry = new ReversibleCryptoAlgorithmRegistry();
        $registry->register(new Aes256GcmAlgorithm());

        return new ReversibleCryptoService(
            $registry,
            ['k1' => $key],
            'k1',
            ReversibleCryptoAlgorithmEnum::AES_256_GCM
        );
    }

    private static function hasher(): PasswordHasher
    {
        $pepper = new class () implements PasswordPepperProviderInterface {
            public function getPepper(): string
            {
                return '';
            }
        };

        return new PasswordHasher($pepper, new ArgonPolicyDTO(1024, 1, 1));
    }

    private static function inactiveKey(): CryptoKeyDTO
    {
        return new CryptoKeyDTO('k1', self::SECRET, KeyStatusEnum::INACTIVE, new DateTimeImmutable('@0'));
    }

    private static function provider(): KeyProviderInterface
    {
        return new class (self::inactiveKey()) implements KeyProviderInterface {
            public function __construct(private readonly CryptoKeyInterface $key)
            {
            }

            public function all(): iterable
            {
                return [$this->key];
            }

            public function active(): CryptoKeyInterface
            {
                return $this->key;
            }

            public function find(string $keyId): CryptoKeyInterface
            {
                throw new RuntimeException('Key not found');
            }

            public function promote(string $keyId): void
            {
            }
        };
    }

    private function containsSecret(mixed $value): bool
    {
        if (is_string($value)) {
            return str_contains($value, self::SHORT_SECRET);
        }

        if ($value instanceof SensitiveParameterValue || (! is_array($value) && ! is_object($value))) {
            return false;
        }

        foreach ((array) $value as $item) {
            if ($this->containsSecret($item)) {
                return true;
            }
        }

        return false;
    }
}
