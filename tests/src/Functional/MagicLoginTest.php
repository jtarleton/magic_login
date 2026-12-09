<?php

declare(strict_types=1);

namespace Drupal\Tests\magic_login\Functional;

use Drupal\Core\Session\AccountInterface;
use Drupal\Core\Test\AssertMailTrait;
use Drupal\Tests\BrowserTestBase;
use Drupal\user\Entity\User;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * End-to-end sign-in flow.
 *
 * @group magic_login
 */
#[Group('magic_login')]
#[RunTestsInSeparateProcesses]
final class MagicLoginTest extends BrowserTestBase {

  use AssertMailTrait;

  /**
   * {@inheritdoc}
   */
  protected static $modules = ['magic_login'];

  /**
   * {@inheritdoc}
   */
  protected $defaultTheme = 'stark';

  /**
   * Requesting, then following, a link signs the user in.
   */
  public function testRequestAndFollowLink(): void {
    $account = $this->drupalCreateUser();

    $this->drupalGet('user/login/link');
    $this->submitForm(['mail' => $account->getEmail()], 'Email me a sign-in link');
    $this->assertSession()->pageTextContains('If we know that email');

    $url = $this->extractLink();
    $this->assertNotNull($url, 'A sign-in link was mailed.');

    // The GET must not authenticate -- it renders a confirmation instead.
    $this->drupalGet($url);
    $this->assertSession()->pageTextContains('You are about to sign in as');
    $this->assertFalse($this->isSignedInAs($account), 'A GET on the link does not open a session.');

    $this->drupalGet($url);
    $this->submitForm([], 'Sign in');
    $this->assertTrue($this->isSignedInAs($account));
  }

  /**
   * A link works exactly once.
   */
  public function testLinkIsSingleUse(): void {
    $account = $this->drupalCreateUser();

    $this->drupalGet('user/login/link');
    $this->submitForm(['mail' => $account->getEmail()], 'Email me a sign-in link');
    $url = $this->extractLink();

    $this->drupalGet($url);
    $this->submitForm([], 'Sign in');
    $this->assertTrue($this->isSignedInAs($account));

    // Drop the session (drupalLogout() expects the core password fields,
    // which this module hides on the login form).
    $this->getSession()->reset();

    $this->drupalGet($url);
    $this->assertSession()->pageTextContains('This sign-in link is no longer valid');
    $this->assertFalse($this->isSignedInAs($account));
  }

  /**
   * An unknown address gets the same response as a known one.
   */
  public function testResponseDoesNotLeakAccountExistence(): void {
    $account = $this->drupalCreateUser();

    $this->drupalGet('user/login/link');
    $this->submitForm(['mail' => $account->getEmail()], 'Email me a sign-in link');
    $known = $this->getSession()->getPage()->getContent();

    $this->drupalGet('user/login/link');
    $this->submitForm(['mail' => 'nobody@example.com'], 'Email me a sign-in link');
    $unknown = $this->getSession()->getPage()->getContent();

    $this->assertSession()->pageTextContains('If we know that email');
    $this->assertSame(
      $this->stripVolatile($known),
      $this->stripVolatile($unknown),
      'The response is byte-identical whether or not the account exists.',
    );
  }

  /**
   * The inline login form button does not burn the core login flood budget.
   */
  public function testLoginFormButtonSkipsAuthValidators(): void {
    $account = $this->drupalCreateUser();

    $this->drupalGet('user/login');
    $this->submitForm(
      ['magic_login_mail' => $account->getEmail()],
      'Email me a sign-in link',
    );

    $this->assertSession()->pageTextContains('If we know that email');
    $this->assertSession()->pageTextNotContains('Unrecognized username or password');

    // The account must still be able to log in with a password afterwards.
    $this->drupalLogin($account);
    $this->assertTrue($this->drupalUserIsLoggedIn($account));
  }

  /**
   * Auto-registration creates an account for a new address.
   */
  public function testAutoRegistration(): void {
    $this->config('magic_login.settings')
      ->set('auto_register', TRUE)
      ->set('require_approval', FALSE)
      ->save();

    $this->drupalGet('user/login/link');
    $this->submitForm(['mail' => 'newcomer@example.com'], 'Email me a sign-in link');

    $url = $this->extractLink();
    $this->assertNotNull($url);

    $this->drupalGet($url);
    $this->submitForm([], 'Sign in');
    $this->assertSession()->pageTextContains('You are signed in.');

    $accounts = \Drupal::entityTypeManager()->getStorage('user')
      ->loadByProperties(['mail' => 'newcomer@example.com']);
    $this->assertCount(1, $accounts);
  }

  /**
   * A blocked account cannot sign in with a link.
   */
  public function testBlockedAccountCannotSignIn(): void {
    $account = $this->drupalCreateUser();

    $this->drupalGet('user/login/link');
    $this->submitForm(['mail' => $account->getEmail()], 'Email me a sign-in link');
    $url = $this->extractLink();

    User::load($account->id())->block()->save();

    $this->drupalGet($url);
    $this->assertSession()->pageTextContains('This sign-in link is no longer valid');
  }

  /**
   * A wrong code comes back as an empty field, and the right one still works.
   *
   * The code script submits a full field on page load; a rejected code left
   * in the field was sent again and again until the rate limit.
   */
  public function testWrongCodeClearsField(): void {
    $account = $this->drupalCreateUser();
    $code = \Drupal::service('magic_login.link_manager')->issueCode($account);
    $wrong = str_pad((string) (((int) $code + 1) % 1000000), 6, '0', STR_PAD_LEFT);

    $this->drupalGet('user/login/code');
    $this->submitForm(['mail' => $account->getEmail(), 'code' => $wrong], 'Sign in');
    $this->assertSession()->pageTextContains('That code didn’t work');
    $this->assertSession()->fieldValueEquals('code', '');
    $this->assertSession()->fieldValueEquals('mail', $account->getEmail());

    $this->submitForm(['code' => $code], 'Sign in');
    $this->assertTrue($this->isSignedInAs($account));
  }

  /**
   * Whether the browser session is signed in as the account.
   *
   * BrowserTestBase::drupalUserIsLoggedIn() only knows sessions opened by
   * drupalLogin(), so this asks the site: only the account itself may open
   * its edit form.
   */
  private function isSignedInAs(AccountInterface $account): bool {
    $this->drupalGet('user/' . $account->id() . '/edit');
    return $this->getSession()->getStatusCode() === 200;
  }

  /**
   * Pulls the sign-in URL out of the most recent captured mail.
   */
  private function extractLink(): ?string {
    $mails = $this->getMails();
    if ($mails === []) {
      return NULL;
    }

    $body = (string) end($mails)['body'];
    preg_match('#https?://\S+/user/login/magic/\S+#', $body, $matches);

    return $matches[0] ?? NULL;
  }

  /**
   * Removes per-request noise so two responses can be compared byte for byte.
   */
  private function stripVolatile(string $html): string {
    // Form build IDs and CSRF tokens differ per request by design. Normalize
    // the whole hidden input: besides its value, the build ID also appears in
    // attributes such as data-drupal-selector (Drupal 12 puts that one before
    // the name, out of reach of a name-to-value match).
    return (string) preg_replace('/<input[^>]*name="(form_build_id|form_token)"[^>]*>/', '<input name="$1">', $html);
  }

}
