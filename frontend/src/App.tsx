import { useEffect, useState } from 'react';
import { api } from './lib/api';
import { Splash, useSplash } from './Splash';
import { AppShell, ApplicationHeader, NavigationItem, SideNavigation } from '@enterprise-ui/react';
import { ProjectList } from './pages/ProjectList';
import { ProjectWorkspace } from './pages/ProjectWorkspace';

type Route = { name: 'projects' } | { name: 'project'; id: string };

/** Parses `#/projects` and `#/projects/:id`. Anything else falls back to the list. */
function parseRoute(hash: string): Route {
  const match = /^#\/projects\/([^/]+)$/.exec(hash);
  return match ? { name: 'project', id: decodeURIComponent(match[1]) } : { name: 'projects' };
}

function useRoute(): Route {
  const [route, setRoute] = useState<Route>(() => parseRoute(window.location.hash));
  useEffect(() => {
    const onChange = () => setRoute(parseRoute(window.location.hash));
    window.addEventListener('hashchange', onChange);
    return () => window.removeEventListener('hashchange', onChange);
  }, []);
  return route;
}

export function App() {
  const route = useRoute();
  const [startupReady] = useState(() => api.listProjects());
  const splash = useSplash(startupReady);
  return (
    <>
    {splash.visible && <Splash fading={splash.fading} />}
    <AppShell
      header={
        <ApplicationHeader
          productName="Firmware Playground"
          secondaryTitle="Reverse engineering workbench"
          homeHref="#/projects"
          user={{ name: 'Analyst' }}
          logo={<img src="/brand/icon-32x32.png" width={24} height={24} alt="" />}
        />
      }
      navigation={
        <SideNavigation activeId="projects" onNavigate={(_, event) => event.preventDefault()}>
          <NavigationItem id="projects" label="Projects" href="#/projects" />
        </SideNavigation>
      }
    >
      {route.name === 'project' ? <ProjectWorkspace projectId={route.id} /> : <ProjectList />}
    </AppShell>
    </>
  );
}
