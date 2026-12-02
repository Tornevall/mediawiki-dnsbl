<?php
declare(strict_types=1);

namespace MediaWiki\Extension\TornevallDNSBL;

use MediaWiki\SpecialPage\SpecialPage;
use MediaWiki\Html\Html;

final class SpecialStatus extends SpecialPage {
    public function __construct() {
        parent::__construct('DNSBLStatus');
    }

    public function execute($subPage) {
        $this->setHeaders();
        $out = $this->getOutput();
        $out->disableClientCache();
        $out->setCdnMaxage(0);
        $out->setRobotPolicy('noindex,nofollow');
        $this->getRequest()->response()->header('X-Robots-Tag: noindex, nofollow');
        $ip = $this->getRequest()->getIP();
        $result = Service::inspect($this->getConfig(), $ip, $this->getAuthority()->isAllowed('dnsbl-bypass'));
        $out->addHTML(Html::element('p', [], $this->msg('tornevalldnsbl-your-ip', $ip)->text()));
        $out->addHTML(Html::element('p', [], $this->msg('tornevalldnsbl-summary-' . $result['state'])->text()));
        if (!$result['rows']) {
            return;
        }
        $items = '';
        foreach ($result['rows'] as $row) {
            $details = implode(', ', array_merge($row['codes'], $row['flags']));
            $items .= Html::element('li', [], $row['name'] . ': ' .
                $this->msg('tornevalldnsbl-result-' . $row['state'])->text() .
                ($details === '' ? '' : ' (' . $details . ')'));
        }
        $out->addHTML(Html::rawElement('ul', [], $items));
    }
}
