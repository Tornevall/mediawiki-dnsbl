<?php
declare(strict_types=1);

namespace MediaWiki\Extension\TornevallDNSBL;

use MediaWiki\SpecialPage\SpecialPage;
use MediaWiki\Html\Html;

final class Hooks {
    public static function onSkinAddFooterLinks($skin, string $key, array &$footerItems): void {
        if ($key === 'places') {
            $footerItems['dnsbl'] = Html::element('a',
                ['href' => SpecialPage::getTitleFor('DNSBLStatus')->getLocalURL()],
                $skin->msg(Service::active($skin->getConfig()) ? 'tornevalldnsbl-footer-active' : 'tornevalldnsbl-footer-disabled')->text()
            );
        }
    }
}
