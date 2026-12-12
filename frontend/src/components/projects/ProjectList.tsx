import { useEffect } from 'react'
import { FolderOpen, Plus } from 'lucide-react'
import { useProjectStore } from '@/stores/projectStore'
import ProjectCard from './ProjectCard'
import { Button } from '@/components/ui/button'
import { CardGridSkeleton, DotMatrixEmpty } from '@/components/ui/coderabbit-loader'

interface ProjectListProps {
  onCreateClick: () => void
}

export default function ProjectList({ onCreateClick }: ProjectListProps) {
  const { projects, loading, fetchProjects, removeProject } = useProjectStore()

  useEffect(() => {
    fetchProjects()
  }, [fetchProjects])

  const handleDelete = (id: string) => {
    if (window.confirm('Delete this project and all its data?')) {
      removeProject(id)
    }
  }

  if (loading && projects.length === 0) {
    return <CardGridSkeleton count={6} />
  }

  if (projects.length === 0) {
    return (
      <DotMatrixEmpty
        icon={<FolderOpen className="h-5 w-5" />}
        title="No firmware targets loaded"
        description="Create a project and upload a router or embedded Linux image to start auditing."
        action={
          <Button type="button" size="sm" onClick={onCreateClick}>
            <Plus className="h-3.5 w-3.5" />
            Create First Project
          </Button>
        }
      />
    )
  }

  return (
    <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2 lg:grid-cols-3">
      {projects.map((p) => (
        <ProjectCard key={p.id} project={p} onDelete={handleDelete} />
      ))}
    </div>
  )
}
