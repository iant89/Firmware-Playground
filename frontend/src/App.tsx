import { useEffect, useState } from 'react';
import { api } from './lib/api';
import { Splash, useSplash } from './Splash';
import { AppShell, ApplicationHeader, NavigationItem, SideNavigation } from '@enterprise-ui/react';
import { ProjectList } from './pages/ProjectList';
import { ProjectWorkspace } from './pages/ProjectWorkspace';
import { ComparisonsPage } from './compare/ComparisonsPage';
import { ComparisonView } from './compare/ComparisonView';

type Route =
  | { name: 'projects' }
  | { name: 'project'; id: string }
  | { name: 'compare'; base: string | null }
  | { name: 'comparison'; id: string };

/** Parses `#/projects`, `#/projects/:id`, `#/compare` (optionally `?base=:id`) and `#/compare/:id`. Anything else falls back to the list. */
export function parseRoute(hash: string): Route {
  const project = /^#\/projects\/([^/?]+)$/.exec(hash);
  if (project) return { name: 'project', id: decodeURIComponent(project[1]) };
  const comparison = /^#\/compare\/([^/?]+)$/.exec(hash);
  if (comparison) return { name: 'comparison', id: decodeURIComponent(comparison[1]) };
  const compare = /^#\/compare(?:\?base=([^&]+))?$/.exec(hash);
  if (compare) return { name: 'compare', base: compare[1] ? decodeURIComponent(compare[1]) : null };
  return { name: 'projects' };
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
        <SideNavigation
          activeId={route.name === 'compare' || route.name === 'comparison' ? 'compare' : 'projects'}
          onNavigate={(id, event) => {
            event.preventDefault();
            window.location.hash = id === 'compare' ? '#/compare' : '#/projects';
          }}
        >
          <NavigationItem id="projects" label="Projects" href="#/projects" />
          <NavigationItem id="compare" label="Compare" href="#/compare" />
        </SideNavigation>
      }
    >
      {route.name === 'project' ? (
        <ProjectWorkspace projectId={route.id} />
      ) : route.name === 'comparison' ? (
        <ComparisonView key={route.id} comparisonId={route.id} />
      ) : route.name === 'compare' ? (
        <ComparisonsPage initialBase={route.base} />
      ) : (
        <ProjectList />
      )}
    </AppShell>
    </>
  );
}
