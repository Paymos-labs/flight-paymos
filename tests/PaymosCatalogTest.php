<?php

declare(strict_types=1);

namespace Paymos\Flight\Tests;

use InvalidArgumentException;
use Paymos\Flight\PaymosCatalog;
use PHPUnit\Framework\TestCase;

final class PaymosCatalogTest extends TestCase
{
    public function testCryptoAssetsAndStablecoinSeparation(): void
    {
        self::assertSame(['USDT', 'USDC', 'USD1', 'DAI'], PaymosCatalog::STABLECOINS);
        self::assertSame(['XAUT'], PaymosCatalog::GOLD_BACKED_ASSETS);
        self::assertSame(['USDT', 'USDC', 'USD1', 'DAI', 'XAUT'], PaymosCatalog::CRYPTO_CURRENCIES);
        self::assertFalse(PaymosCatalog::isStablecoin('XAUT'));
        self::assertTrue(PaymosCatalog::isGoldBackedAsset('XAUT'));
        self::assertSame(2, PaymosCatalog::currencyMinorUnits('USDT'));
        self::assertSame(2, PaymosCatalog::currencyMinorUnits('USDC'));
        self::assertSame(2, PaymosCatalog::currencyMinorUnits('USD1'));
        self::assertSame(2, PaymosCatalog::currencyMinorUnits('DAI'));
        self::assertSame(6, PaymosCatalog::currencyMinorUnits('XAUT'));
        self::assertSame('gold_backed', PaymosCatalog::assetKind('XAUT'));
        self::assertSame('stablecoin', PaymosCatalog::assetKind('USDT'));
        self::assertMatchesRegularExpression('/^paymos-flight\/\d+\.\d+\.\d+$/', PaymosCatalog::userAgent());
    }

    public function testNetworksDepositVsWithdrawalAndSignedChainIds(): void
    {
        self::assertCount(13, PaymosCatalog::DEPOSIT_NETWORKS);
        self::assertCount(11, PaymosCatalog::WITHDRAWAL_NETWORKS);
        self::assertSame(PaymosCatalog::WITHDRAWAL_NETWORKS, PaymosCatalog::PAYMENT_CHANNEL_NETWORKS);
        self::assertSame(['NEAR', 'SUI'], PaymosCatalog::DEPOSIT_ONLY_NETWORKS);

        self::assertTrue(PaymosCatalog::isDepositNetwork('NEAR'));
        self::assertTrue(PaymosCatalog::isDepositNetwork('SUI'));
        self::assertFalse(PaymosCatalog::isWithdrawalNetwork('NEAR'));
        self::assertFalse(PaymosCatalog::isWithdrawalNetwork('SUI'));
        self::assertFalse(PaymosCatalog::isPaymentChannelNetwork('NEAR'));
        self::assertFalse(PaymosCatalog::isPaymentChannelNetwork('SUI'));

        self::assertSame(-239, PaymosCatalog::chainIdForNetwork('TON'));
        self::assertSame(-3, PaymosCatalog::chainIdForNetwork('TON_TESTNET'));
        self::assertSame(-2, PaymosCatalog::chainIdForNetwork('SOL'));
        self::assertSame(-15, PaymosCatalog::chainIdForNetwork('NEAR'));
        self::assertSame(-21, PaymosCatalog::chainIdForNetwork('SUI'));
        self::assertSame(728126428, PaymosCatalog::chainIdForNetwork('TRC20'));
        self::assertSame(1, PaymosCatalog::chainIdForNetwork('ERC20'));
        self::assertSame(9745, PaymosCatalog::chainIdForNetwork('PLASMA'));
    }

    public function testExactFortyFiveFiatMinorUnits(): void
    {
        self::assertCount(45, PaymosCatalog::FIAT_MINOR_UNITS);
        $zero = array_keys(array_filter(PaymosCatalog::FIAT_MINOR_UNITS, static fn(int $dp): bool => $dp === 0));
        $three = array_keys(array_filter(PaymosCatalog::FIAT_MINOR_UNITS, static fn(int $dp): bool => $dp === 3));
        $two = array_keys(array_filter(PaymosCatalog::FIAT_MINOR_UNITS, static fn(int $dp): bool => $dp === 2));

        self::assertSame(['CLP', 'JPY', 'KRW', 'VND'], $zero);
        self::assertSame(['BHD', 'KWD'], $three);
        self::assertCount(39, $two);

        self::assertSame('1500', PaymosCatalog::formatMinorAmount(1500, 'JPY'));
        self::assertSame('12.345', PaymosCatalog::formatMinorAmount(12345, 'KWD'));
        self::assertSame('49.90', PaymosCatalog::formatMinorAmount(4990, 'USD'));
        self::assertSame('0.012345', PaymosCatalog::formatMinorAmount(12345, 'XAUT'));
    }

    public function testNineInvoiceStatusesTransitionsAndEighteenWebhookEvents(): void
    {
        self::assertCount(9, PaymosCatalog::INVOICE_STATUSES);
        self::assertCount(18, PaymosCatalog::WEBHOOK_EVENTS);

        self::assertTrue(PaymosCatalog::canTransitionInvoiceStatus('awaiting_client', 'awaiting_payment'));
        self::assertTrue(PaymosCatalog::canTransitionInvoiceStatus('awaiting_client', 'cancelled'));
        self::assertFalse(PaymosCatalog::canTransitionInvoiceStatus('awaiting_client', 'paid'));
        self::assertFalse(PaymosCatalog::canTransitionInvoiceStatus('awaiting_payment', 'cancelled'));
        self::assertTrue(PaymosCatalog::canTransitionInvoiceStatus('confirming', 'underpaid_waiting'));
        self::assertTrue(PaymosCatalog::canTransitionInvoiceStatus('confirming', 'awaiting_payment'));
        self::assertTrue(PaymosCatalog::canTransitionInvoiceStatus('underpaid_waiting', 'confirming'));
        self::assertTrue(PaymosCatalog::canTransitionInvoiceStatus('underpaid_waiting', 'awaiting_payment'));
        self::assertFalse(PaymosCatalog::canTransitionInvoiceStatus('paid', 'expired'));
        self::assertTrue(PaymosCatalog::canTransitionInvoiceStatus('paid', 'paid'));
    }

    public function testPrefixedResourceIdValidators(): void
    {
        self::assertSame('inv_abc123', PaymosCatalog::validateInvoiceId('inv_abc123'));
        self::assertSame('prj_flight01', PaymosCatalog::validateProjectId('prj_flight01'));
        self::assertSame('pc_chan01', PaymosCatalog::validatePaymentChannelId('pc_chan01'));
        self::assertSame('pcd_dep01', PaymosCatalog::validatePaymentChannelDepositId('pcd_dep01'));
        self::assertSame('wdr_out01', PaymosCatalog::validateWithdrawalId('wdr_out01'));

        $badCases = [
            [fn(): string => PaymosCatalog::validateInvoiceId('abc123'), 'unprefixed invoice_id'],
            [fn(): string => PaymosCatalog::validateInvoiceId('inv_'), 'empty invoice suffix'],
            [fn(): string => PaymosCatalog::validateProjectId('inv_123'), 'wrong prefix project_id'],
            [fn(): string => PaymosCatalog::validatePaymentChannelId('pcd_123'), 'pcd_ passed as pc_'],
            [fn(): string => PaymosCatalog::validatePaymentChannelDepositId('pc_123'), 'pc_ passed as pcd_'],
            [fn(): string => PaymosCatalog::validateWithdrawalId('inv_123'), 'inv_ passed as wdr_'],
            [fn(): string => PaymosCatalog::validateWithdrawalId("wdr_123\n"), 'control char in id'],
        ];
        foreach ($badCases as [$fn, $label]) {
            try {
                $fn();
                self::fail("Expected InvalidArgumentException for {$label}");
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testHostedCheckoutUrlAllowlistAndInvoiceIdBinding(): void
    {
        self::assertSame(
            'https://checkout.paymos.io/invoice/inv_abc123',
            PaymosCatalog::validateHostedCheckoutUrl('https://checkout.paymos.io/invoice/inv_abc123', 'inv_abc123')
        );
        self::assertSame(
            'https://pay.paymos.io/i/inv_abc123',
            PaymosCatalog::validateHostedCheckoutUrl('https://pay.paymos.io/i/inv_abc123', 'inv_abc123')
        );

        $invalidUrls = [
            'https://checkout.paymos.io/invoice/inv_other',
            'http://checkout.paymos.io/invoice/inv_abc123',
            'https://evil.example/invoice/inv_abc123',
            'https://checkout.paymos.io/invoice/inv_abc123?redirect=1',
            'https://checkout.paymos.io/invoice/inv_abc123#frag',
        ];
        foreach ($invalidUrls as $badUrl) {
            try {
                PaymosCatalog::validateHostedCheckoutUrl($badUrl, 'inv_abc123');
                self::fail("Expected InvalidArgumentException for {$badUrl}");
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }
}
