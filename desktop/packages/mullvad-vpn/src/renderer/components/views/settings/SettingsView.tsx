import { messages } from '../../../../shared/gettext';
import { usePop } from '../../../history/hooks';
import { FlexColumn } from '../../../lib/components/flex-column';
import { View } from '../../../lib/components/view';
import { useUserInterfaceConnectedToDaemon } from '../../../redux/hooks';
import { AppNavigationHeader } from '../../';
import { BackAction } from '../../keyboard-navigation';
import { SettingsNavigationScrollbars } from '../../Layout';
import { NavigationContainer } from '../../NavigationContainer';
import {
  ApiAccessMethodsListItem,
  AppInfoListItem,
  CustomVpnConfigsListItem,
  DaitaListItem,
  DebugListItem,
  MultihopListItem,
  QuitButton,
  SplitTunnelingListItem,
  SupportListItem,
  UserInterfaceSettingsListItem,
  VpnSettingsListItem,
} from './components';
import { useShowDebug, useShowSplitTunneling, useShowSubSettings } from './hooks';

export function SettingsView() {
  const pop = usePop();

  const showSubSettings = useShowSubSettings();
  const showSplitTunneling = useShowSplitTunneling();
  const connectedToDaemon = useUserInterfaceConnectedToDaemon();
  const showDebug = useShowDebug();

  return (
    <View backgroundColor="darkBlue">
      <BackAction action={pop}>
        <NavigationContainer>
          <AppNavigationHeader
            title={
              // TRANSLATORS: Title label in navigation bar
              messages.pgettext('settings-view', 'Settings')
            }
            titleVisible
          />

          <SettingsNavigationScrollbars fillContainer>
            <View.Content>
              <View.Container horizontalMargin="medium" gap="large" flexDirection="column">
                <FlexColumn gap="medium">
                  {showSubSettings ? (
                    <>
                      <FlexColumn>
                        <DaitaListItem />
                        <MultihopListItem />
                        <VpnSettingsListItem />
                        <UserInterfaceSettingsListItem />
                      </FlexColumn>
                      {showSplitTunneling && <SplitTunnelingListItem position="solo" />}
                    </>
                  ) : (
                    <>
                      <UserInterfaceSettingsListItem position="solo" />
                      {/* Split tunneling also applies to own configs, so guests get it too. */}
                      {showSplitTunneling && connectedToDaemon && (
                        <SplitTunnelingListItem position="solo" />
                      )}
                    </>
                  )}

                  <FlexColumn>
                    <CustomVpnConfigsListItem />
                    <ApiAccessMethodsListItem />
                  </FlexColumn>

                  <FlexColumn>
                    <SupportListItem />
                    <AppInfoListItem />
                  </FlexColumn>

                  {showDebug && <DebugListItem />}
                </FlexColumn>
                <QuitButton />
              </View.Container>
            </View.Content>
          </SettingsNavigationScrollbars>
        </NavigationContainer>
      </BackAction>
    </View>
  );
}
